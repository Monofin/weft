//! Prints the QR code string and Manual Pairing Code for a payload.
//!
//! `onboarding_codes VID PID FLOW CAPS DISCRIMINATOR PASSCODE`, numbers in
//! decimal or 0x hex.

use weft_onboarding::{
    Capabilities, CommissioningFlow, Discriminator, Extensions, ManualCode, Passcode, Payload,
};

fn num(s: &str) -> u32 {
    match s.strip_prefix("0x") {
        Some(h) => u32::from_str_radix(h, 16).expect("hex"),
        None => s.parse().expect("number"),
    }
}

fn main() {
    let a: Vec<u32> = std::env::args().skip(1).map(|s| num(&s)).collect();
    let [vid, pid, flow, caps, disc, pass] = a[..] else {
        eprintln!("usage: onboarding_codes VID PID FLOW CAPS DISCRIMINATOR PASSCODE");
        std::process::exit(2);
    };
    let p = Payload {
        vendor_id: vid as u16,
        product_id: pid as u16,
        flow: match flow {
            0 => CommissioningFlow::Standard,
            1 => CommissioningFlow::UserIntent,
            _ => CommissioningFlow::Custom,
        },
        capabilities: Capabilities::from_bits(caps as u8),
        discriminator: Discriminator::new(disc as u16).expect("discriminator"),
        passcode: Passcode::new(pass).expect("passcode"),
        extensions: Extensions::default(),
    };
    println!("{}", p.to_qr_string().expect("qr"));
    println!("{}", ManualCode::from_payload(&p));
}
