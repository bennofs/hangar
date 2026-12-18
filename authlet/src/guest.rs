//! Single-threaded wasm32 only. Hyperlight restores the post-init snapshot
//! before each invocation, then writes the previous image to the SAME address.
//! Never deserialize an image from a client or another module/session.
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
    task::{Context, Wake, Waker},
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
static mut INPUT_LEN: usize = 0;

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
    initialized: u32,
    heap: Heap,
    session: Session,
    signal: Option<Arc<Signal>>,
    task: Option<Pin<Box<dyn Future<Output = ()>>>>,
}

const SCRATCH: usize = 5 << 20;

// Hyperlight allocates one input and reads a length-prefixed output.
// Reserve four bytes before BASE so neither direction moves the image.
#[unsafe(no_mangle)]
unsafe extern "C" fn malloc(len: usize) -> *mut u8 {
    unsafe {
        INPUT_LEN = len;
        if BASE.is_null() {
            return System.alloc(Layout::from_size_align(len, 1).unwrap());
        }
        assert!(len >= SIZE && len <= SIZE + SCRATCH);
        BASE
    }
}

#[unsafe(no_mangle)]
extern "C" fn free(_: *mut u8) {}

/// # Safety
/// Called once with the host's configuration in the allocation from malloc.
pub unsafe fn init(input: *const u8, asynchronous: bool) -> i32 {
    unsafe {
        let size: u32 = from_slice(slice::from_raw_parts(input, INPUT_LEN)).unwrap();
        SIZE = size as usize;
        if asynchronous
            && SIZE < size_of::<State>() + talc::min_first_heap_size::<talc::DefaultBinning>()
        {
            return 0;
        }

        let layout = Layout::from_size_align(16 + SIZE + SCRATCH, 16).unwrap();
        let region = System.alloc(layout);
        assert!(!region.is_null());
        BASE = region.add(16);
        1
    }
}

/// # Safety
/// Called once after restore with the input returned by malloc. The host
/// supplies zeroes on first use and the exact previous image thereafter.
pub unsafe fn run<F: Future<Output = ()> + 'static>(
    input: *mut u8,
    handle: impl FnOnce(&'static Session, Bytes) -> F,
) -> *const u8 {
    unsafe {
        assert!(input == BASE);
        let state = input.cast::<State>();
        if ptr::addr_of!((*state).initialized).read() == 0 {
            state.write(State {
                initialized: 1,
                heap: Heap::new(Manual),
                session: Session::default(),
                signal: None,
                task: None,
            });
            (*state)
                .heap
                .claim(input.add(size_of::<State>()), SIZE - size_of::<State>())
                .unwrap();
        }
        let session = &(*state).session;
        // Decode the environment in scratch memory. Only explicit copies
        // made by the authlet may survive this invocation.
        let mut de = serde_cbor::Deserializer::from_slice(slice::from_raw_parts(
            input.add(SIZE),
            INPUT_LEN - SIZE,
        ));
        session.env.replace(Env::deserialize(&mut de).unwrap());
        ACTIVE = &raw const (*state).heap;
        // Decode into owned session allocations. No borrow of the transient
        // event buffer can reach the suspended future.
        let event = Event::deserialize(&mut de).unwrap();
        de.end().unwrap();
        let task = match &mut (*state).task {
            Some(task) => {
                session.events.borrow_mut().push_back(event);
                task
            }
            slot @ None => {
                let Event::Request(first) = event else {
                    unreachable!("a connection starts with a client request")
                };
                slot.insert(Box::pin(handle(session, first)))
            }
        };
        let signal = (*state)
            .signal
            .get_or_insert_with(|| Arc::new(Signal(AtomicBool::new(false))));
        let waker = Waker::from(signal.clone());
        loop {
            if task
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_ready()
            {
                session.actions.borrow_mut().push(Action::End);
                break;
            }
            if !signal.0.swap(false, Ordering::Relaxed) {
                break;
            }
        }
        drop(waker);

        ACTIVE = ptr::null();
        drop(session.env.take());
        let mut actions = session.actions.borrow_mut();
        let encoded = to_vec(&*actions).unwrap();
        actions.clear();
        finish(input, &encoded)
    }
}

/// # Safety
/// Same host contract as run. The event borrow ends before writing output.
pub unsafe fn run_sync(
    input: *mut u8,
    call: fn(Env, &mut [u8], Event<&[u8]>) -> Vec<Action>,
) -> *const u8 {
    unsafe {
        assert!(input == BASE);
        let state = slice::from_raw_parts_mut(input, SIZE);
        let mut de = serde_cbor::Deserializer::from_slice(slice::from_raw_parts(
            input.add(SIZE),
            INPUT_LEN - SIZE,
        ));
        let env = Env::deserialize(&mut de).unwrap();
        let event = Event::deserialize(&mut de).unwrap();
        de.end().unwrap();
        let actions = call(env, state, event);
        finish(input, &to_vec(&actions).unwrap())
    }
}

unsafe fn finish(input: *mut u8, encoded: &[u8]) -> *const u8 {
    unsafe {
        let scratch = input.add(SIZE);
        assert!(encoded.len() <= SCRATCH);
        ptr::copy_nonoverlapping(encoded.as_ptr(), scratch, encoded.len());
        let header = input.sub(4);
        header.cast::<u32>().write((SIZE + encoded.len()) as u32);
        header
    }
}
