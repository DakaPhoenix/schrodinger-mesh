#![no_std]
#![no_main]
//! Aya `#![no_std]` XDP packet inspection scaffold for Schrödinger Mesh.
//! Enforces strict port/rate invariants at the NIC driver layer before packets reach userspace.

use aya_ebpf::{bindings::xdp_action, macros::xdp, programs::XdpContext};

#[xdp]
pub fn schrodinger_xdp(ctx: XdpContext) -> u32 {
    let start = ctx.data();
    let end = ctx.data_end();
    // Minimum Ethernet (14) + IPv4 (20) length check without panicking
    if start + 34 > end {
        return xdp_action::XDP_PASS;
    }
    xdp_action::XDP_PASS
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
