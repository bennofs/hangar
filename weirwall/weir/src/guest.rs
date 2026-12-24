//! Single-threaded wasm32 only. Hyperlight restores the post-init snapshot
//! before each invocation, then writes the previous image to the SAME address.
//! Never deserialize an image from a client or another module/connection.
use super::*;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    mem::size_of,
    pin::Pin,
    ptr, slice,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context as TaskContext, Wake, Waker},
};
use talc::{TalcCell, source::Manual};

type Heap = TalcCell<Manual>;

struct Allocator;
#[global_allocator]
static ALLOCATOR: Allocator = Allocator;

// No threads, imports or reentry. Only allocations made while polling
// belong to the persistent heap. Serialization uses snapshot scratch space.
static mut ACTIVE: *const Heap = ptr::null();
static mut BASE: *mut u8 = ptr::null_mut();
static mut SIZE: usize = 0;
static mut NEXT_ARG: usize = 0;
static mut ENV_LEN: usize = 0;
static mut EVENT_LEN: usize = 0;

unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe {
            match ACTIVE.as_ref() {
                Some(heap) => heap.alloc(layout),
                None => System.alloc(layout),
            }
        }
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        unsafe {
            if (p as usize).wrapping_sub(BASE as usize) < SIZE {
                (*BASE.cast::<State>()).heap.dealloc(p, layout)
            } else {
                System.dealloc(p, layout)
            }
        }
    }
}

struct Signal(AtomicBool);
impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

#[repr(C)]
struct State {
    heap_end: Option<ptr::NonNull<u8>>,
    heap: Heap,
    ctx: Context,
    signal: Option<Arc<Signal>>,
    task: Option<Pin<Box<dyn Future<Output = Result<(), Denial>>>>>,
}

// Hyperlight marshals the three byte arguments in order. Restoring the
// post-init snapshot resets NEXT_ARG and keeps each region at a fixed offset.
#[unsafe(no_mangle)]
unsafe extern "C" fn malloc(len: usize) -> *mut u8 {
    unsafe {
        NEXT_ARG += 1;
        match NEXT_ARG {
            1 if len <= MAX_MEMORY => {
                SIZE = len;
                BASE
            }
            2 if len <= MAX_ENV => {
                ENV_LEN = len;
                BASE.add(MAX_MEMORY)
            }
            3 if len <= MAX_EVENT => {
                EVENT_LEN = len;
                BASE.add(MAX_MEMORY + MAX_ENV)
            }
            _ => panic!("invalid invocation"),
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn free(_: *mut u8) {}

/// # Safety
/// Called once before any invocation.
pub unsafe fn init(size: u32, asynchronous: bool) -> i32 {
    unsafe {
        if size as usize > MAX_MEMORY
            || (asynchronous
                && (size as usize)
                    < size_of::<State>() + talc::min_first_heap_size::<talc::DefaultBinning>())
        {
            return 0;
        }
        // Leave room for the length prefix of the packed return value.
        let layout = Layout::from_size_align(16 + MAX_MEMORY + MAX_ENV + MAX_EVENT, 16).unwrap();
        let region = System.alloc(layout);
        assert!(!region.is_null());
        BASE = region.add(16);
        1
    }
}

/// # Safety
/// Called once after restore with the input returned by malloc. The host
/// supplies zeroes on first use and the exact previous image thereafter.
pub unsafe fn run<F: Future<Output = Result<(), Denial>> + 'static>(
    input: *mut u8,
    env: *const u8,
    event: *const u8,
    limit: Option<usize>,
    handle: impl FnOnce(&'static Context, Bytes) -> F,
) -> *const u8 {
    unsafe {
        assert!(input == BASE);
        if let Some(limit) = limit {
            // malloc saw only the saved prefix. The restored baseline owns
            // the rest of the arena, including any newly granted capacity.
            assert!(INITIAL_IMAGE.len() <= SIZE && SIZE <= limit && limit <= MAX_MEMORY);
            SIZE = limit;
        }
        let state = input.cast::<State>();
        if let Some(end) = ptr::addr_of!((*state).heap_end).read() {
            (*state).heap_end = Some((*state).heap.extend(end, input.add(SIZE)));
        } else {
            state.write(State {
                heap_end: None,
                heap: Heap::new(Manual),
                ctx: Context::default(),
                signal: None,
                task: None,
            });
            (*state).heap_end = Some(
                (*state)
                    .heap
                    .claim(input.add(size_of::<State>()), SIZE - size_of::<State>())
                    .unwrap(),
            );
        }
        let ctx = &(*state).ctx;
        // Decode the environment in scratch memory. Only explicit copies
        // made by the weir may survive this invocation.
        ctx.env
            .replace(from_slice(slice::from_raw_parts(env, ENV_LEN)).unwrap());
        ACTIVE = &raw const (*state).heap;
        // Decode into owned connection allocations. No borrow of the transient
        // event buffer can reach the suspended future.
        let mut events: Vec<Event> = from_slice(slice::from_raw_parts(event, EVENT_LEN)).unwrap();
        let task = match &mut (*state).task {
            Some(task) => {
                ctx.dispatch(events.drain(..));
                task
            }
            slot @ None => {
                let Some(Event::Request(first)) = events.first() else {
                    unreachable!("a connection starts with a client request")
                };
                let task = slot.insert(Box::pin(handle(ctx, first.clone())));
                ctx.dispatch(events.drain(1..));
                task
            }
        };
        let signal = (*state)
            .signal
            .get_or_insert_with(|| Arc::new(Signal(AtomicBool::new(false))));
        let waker = Waker::from(signal.clone());
        loop {
            if let Poll::Ready(result) = task.as_mut().poll(&mut TaskContext::from_waker(&waker)) {
                ctx.actions.borrow_mut().push(match result {
                    Ok(()) => Action::End,
                    Err(Denial { code, message }) => Action::Deny { code, message },
                });
                break;
            }
            if !signal.0.swap(false, Ordering::Relaxed) {
                break;
            }
        }
        drop(waker);

        ACTIVE = ptr::null();
        drop(ctx.env.take());
        let mut actions = ctx.actions.borrow_mut();
        let encoded = to_vec(&*actions).unwrap();
        actions.clear();
        drop(actions);
        if limit.is_some() {
            // Talc removes only the free tail and updates its free lists.
            // Live pointers stay fixed, and extend restores capacity next poll.
            let end = (*state).heap_end.unwrap();
            let trimmed = (*state).heap.truncate(end, ptr::null_mut()).unwrap();
            (*state).heap_end = Some(trimmed);
            SIZE = trimmed.as_ptr().offset_from(input) as usize;
        }
        finish(input, &encoded, limit.is_some())
    }
}

/// # Safety
/// Same host contract as run. The event borrow ends before writing output.
pub unsafe fn run_sync(
    input: *mut u8,
    env: *const u8,
    event: *const u8,
    call: fn(Env, &mut [u8], Vec<Event<&[u8]>>) -> Vec<Action>,
) -> *const u8 {
    unsafe {
        assert!(input == BASE);
        let state = slice::from_raw_parts_mut(input, SIZE);
        let env = from_slice(slice::from_raw_parts(env, ENV_LEN)).unwrap();
        let events = from_slice(slice::from_raw_parts(event, EVENT_LEN)).unwrap();
        let actions = call(env, state, events);
        finish(input, &to_vec(&actions).unwrap(), false)
    }
}

unsafe fn finish(input: *mut u8, encoded: &[u8], compact: bool) -> *const u8 {
    unsafe {
        let scratch = input.add(SIZE);
        assert!(encoded.len() <= MAX_ACTIONS);
        ptr::copy_nonoverlapping(encoded.as_ptr(), scratch, encoded.len());
        // Hyperlight consumes the outer length. Only compact results
        // need an inner length to locate the CBOR action array.
        let mut header = input.sub(4);
        if compact {
            header.cast::<u32>().write(SIZE as u32);
            header = header.sub(4);
        }
        header
            .cast::<u32>()
            .write((SIZE + encoded.len() + 4 * usize::from(compact)) as u32);
        header
    }
}
