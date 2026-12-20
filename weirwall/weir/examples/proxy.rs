mod relay;

use weirwall_weir::{Bytes, Context, Denial};

pub async fn handle(ctx: &Context, input: Bytes) -> Result<(), Denial> {
    relay::run(ctx, input).await
}

weirwall_weir::export!(handle);
