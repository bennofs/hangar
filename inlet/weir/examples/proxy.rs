mod relay;

use inlet_weir::{Bytes, Context, Denial};

pub async fn handle(ctx: &Context, input: Bytes) -> Result<(), Denial> {
    relay::run(ctx, input).await
}

inlet_weir::export!(handle);
