//! The bitmaps and small enumerations DeviceModel records carry: the
//! Pairing and Reset Hint values (Table 5) with their instructions, the
//! Custom Flow (5.1.1.3), the Discovery Capabilities Bitmask (Table 60),
//! the Enhanced Setup Flow options (Table 83), and the ICD
//! UserActiveModeTrigger hint (9.16.6.7) with its instruction.

use weft_dnssd::matter::{PH_MAY_USE_PI, PH_NEEDS_PI, pairing_instruction_valid};

use super::{Invalid, invalid};

/// The longest instruction a DeviceModel record may carry for a pairing or
/// factory reset hint (11.23.7.11, 11.23.7.13, 11.23.7.31).
pub const MAX_STEPS_INSTRUCTION_LEN: usize = 1024;

/// Bits of the Pairing and Reset Hint values (Table 5).
pub mod pairing_hint {
    /// Power Cycle.
    pub const POWER_CYCLE: u32 = 1 << 0;
    /// Device Manufacturer URL/App.
    pub const MANUFACTURER_URL: u32 = 1 << 1;
    /// Administrator.
    pub const ADMINISTRATOR: u32 = 1 << 2;
    /// Settings menu on the Node.
    pub const SETTINGS_MENU: u32 = 1 << 3;
    /// Custom Instruction.
    pub const CUSTOM_INSTRUCTION: u32 = 1 << 4;
    /// Device Manual.
    pub const DEVICE_MANUAL: u32 = 1 << 5;
    /// Press Reset Button.
    pub const RESET_BUTTON: u32 = 1 << 6;
    /// Press Reset Button for N seconds.
    pub const RESET_BUTTON_SECONDS: u32 = 1 << 8;
    /// Power Cycle N times.
    pub const POWER_CYCLE_TIMES: u32 = 1 << 20;
    /// Power Cycle Until Indication: the last defined bit.
    pub const POWER_CYCLE_UNTIL_INDICATION: u32 = 1 << 22;
    /// Every defined bit.
    pub const DEFINED: u32 = (1 << 23) - 1;
}

/// How an instruction string depends on a hint bit (Table 5, Instruction
/// Dependency column).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstructionDependency {
    /// The instruction is required and gives the bit's parameter.
    Mandatory,
    /// The instruction may give extra detail, such as a light colour.
    Optional,
    /// The bit does not use an instruction.
    None,
}

/// The Instruction Dependency of one Pairing and Reset Hint bit.
pub fn instruction_dependency(bit: u32) -> InstructionDependency {
    let m = 1u32.checked_shl(bit).unwrap_or(0);
    if PH_NEEDS_PI & m != 0 {
        InstructionDependency::Mandatory
    } else if PH_MAY_USE_PI & m != 0 {
        InstructionDependency::Optional
    } else {
        InstructionDependency::None
    }
}

/// Checks a Pairing and Reset Hint bitmap and its instruction as a
/// DeviceModel record carries them (11.23.7.10 to 11.23.7.13, 11.23.7.30,
/// 11.23.7.31): at most one bit whose instruction is mandatory; the
/// instruction present exactly when such a bit is set, or optionally for a
/// bit that may use one; and the instruction in the form the bit sets.
pub fn check_steps(
    hint_field: &'static str,
    hint: u32,
    instruction_field: &'static str,
    instruction: Option<&str>,
) -> Result<(), Invalid> {
    if (hint & PH_NEEDS_PI).count_ones() > 1 {
        return Err(invalid(
            hint_field,
            "more than one bit needs an instruction",
        ));
    }
    match instruction {
        None if hint & PH_NEEDS_PI != 0 => Err(invalid(instruction_field, "required by the hint")),
        None => Ok(()),
        Some(i) if i.len() > MAX_STEPS_INSTRUCTION_LEN => {
            Err(invalid(instruction_field, "too long"))
        }
        Some(_) if hint & (PH_NEEDS_PI | PH_MAY_USE_PI) == 0 => Err(invalid(
            instruction_field,
            "no hint bit uses an instruction",
        )),
        Some(i) if !pairing_instruction_valid(hint, i) => Err(invalid(
            instruction_field,
            "not in the form the hint bit sets",
        )),
        Some(_) => Ok(()),
    }
}

/// One way to reach a target state, as a commissioner presents it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    /// The hint bit index (Table 5).
    pub bit: u32,
    /// The instruction that goes with it, when the bit uses one.
    pub instruction: Option<String>,
}

/// The defined bits of a hint, each with the instruction when the bit uses
/// one. Bits this implementation does not know are left out, as 4.3.1.11
/// allows.
pub fn steps(hint: u32, instruction: Option<&str>) -> Vec<Step> {
    (0..32)
        .filter(|b| hint & pairing_hint::DEFINED & (1 << b) != 0)
        .map(|bit| Step {
            bit,
            instruction: match instruction_dependency(bit) {
                InstructionDependency::None => None,
                _ => instruction.map(str::to_owned),
            },
        })
        .collect()
}

/// The Custom Flow of the onboarding payload and of the DeviceModel
/// record (5.1.1.3, 11.23.7.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CustomFlow {
    /// 0: nothing beyond power.
    Standard,
    /// 1: user interaction, described by CommissioningModeInitialStepsHint.
    UserIntent,
    /// 2: the manufacturer's custom flow at CommissioningCustomFlowUrl.
    Custom,
}

impl CustomFlow {
    /// The flow for an encoded value; 3 is not a flow.
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Standard),
            1 => Some(Self::UserIntent),
            2 => Some(Self::Custom),
            _ => None,
        }
    }
}

/// Bits of the Discovery Capabilities Bitmask (Table 60).
pub mod discovery {
    /// Bit 0, reserved, always 0.
    pub const RESERVED: u8 = 1 << 0;
    /// BLE.
    pub const BLE: u8 = 1 << 1;
    /// On IP network.
    pub const ON_NETWORK: u8 = 1 << 2;
    /// Wi-Fi Public Action Frame.
    pub const WIFI_PAF: u8 = 1 << 3;
    /// NFC Transport Layer.
    pub const NFC: u8 = 1 << 4;
    /// Thread Commissioning Protocol.
    pub const THREAD: u8 = 1 << 5;
    /// The highest value a DeviceModel record may carry (11.23.7.7).
    pub const MAX: u8 = 62;
}

/// Bits of the Enhanced Setup Flow options (Table 83).
pub mod esf_options {
    /// TC on initial Commission.
    pub const TC_ON_INITIAL: u16 = 1 << 0;
    /// Disallow user TC responses reuse for required TC.
    pub const NO_REUSE_REQUIRED: u16 = 1 << 1;
    /// Disallow user TC responses reuse for non-required TC.
    pub const NO_REUSE_OPTIONAL: u16 = 1 << 2;
    /// Disallow user TC responses reuse between PIDs.
    pub const NO_REUSE_ACROSS_PIDS: u16 = 1 << 3;
}

/// Bits of the UserActiveModeTriggerHint (9.16.5.1, 9.16.6.7).
pub mod uat {
    /// PowerCycle.
    pub const POWER_CYCLE: u32 = 1 << 0;
    /// CustomInstruction.
    pub const CUSTOM_INSTRUCTION: u32 = 1 << 2;
    /// ActuateSensorSeconds.
    pub const ACTUATE_SENSOR_SECONDS: u32 = 1 << 5;
    /// ActuateSensorTimes.
    pub const ACTUATE_SENSOR_TIMES: u32 = 1 << 6;
    /// ActuateSensorLightsBlink.
    pub const ACTUATE_SENSOR_LIGHTS_BLINK: u32 = 1 << 7;
    /// ResetButtonLightsBlink.
    pub const RESET_BUTTON_LIGHTS_BLINK: u32 = 1 << 9;
    /// ResetButtonSeconds.
    pub const RESET_BUTTON_SECONDS: u32 = 1 << 10;
    /// ResetButtonTimes.
    pub const RESET_BUTTON_TIMES: u32 = 1 << 11;
    /// SetupButtonSeconds.
    pub const SETUP_BUTTON_SECONDS: u32 = 1 << 13;
    /// SetupButtonLightsBlink.
    pub const SETUP_BUTTON_LIGHTS_BLINK: u32 = 1 << 14;
    /// SetupButtonTimes.
    pub const SETUP_BUTTON_TIMES: u32 = 1 << 15;
    /// AppDefinedButton.
    pub const APP_DEFINED_BUTTON: u32 = 1 << 16;
    /// Bits whose instruction is a count or a duration N.
    pub const NUMBER: u32 = ACTUATE_SENSOR_SECONDS
        | ACTUATE_SENSOR_TIMES
        | RESET_BUTTON_SECONDS
        | RESET_BUTTON_TIMES
        | SETUP_BUTTON_SECONDS
        | SETUP_BUTTON_TIMES;
    /// Bits whose instruction, when present, is an RGB colour.
    pub const COLOUR: u32 =
        ACTUATE_SENSOR_LIGHTS_BLINK | RESET_BUTTON_LIGHTS_BLINK | SETUP_BUTTON_LIGHTS_BLINK;
    /// Every bit with an instruction dependency.
    pub const DEPENDENT: u32 = NUMBER | COLOUR | CUSTOM_INSTRUCTION | APP_DEFINED_BUTTON;
    /// The longest instruction (9.16.6.8).
    pub const MAX_INSTRUCTION_LEN: usize = 128;
}

/// Checks an IcdUserActiveModeTriggerHint and its instruction as a
/// DeviceModel record carries them (11.23.7.28, 11.23.7.29), by the rules
/// the ICD Management cluster sets for its attributes (9.16.6.7,
/// 9.16.6.8).
pub fn check_uat(hint: Option<u32>, instruction: Option<&str>) -> Result<(), Invalid> {
    const H: &str = "IcdUserActiveModeTriggerHint";
    const I: &str = "IcdUserActiveModeTriggerInstruction";
    let Some(hint) = hint else {
        return match instruction {
            Some(_) => Err(invalid(I, "present without a hint")),
            None => Ok(()),
        };
    };
    let dep = hint & uat::DEPENDENT;
    if dep.count_ones() > 1 {
        return Err(invalid(H, "more than one bit needs an instruction"));
    }
    let Some(i) = instruction else {
        // The lights-blink bits may leave the instruction out.
        return if dep & !uat::COLOUR != 0 {
            Err(invalid(I, "required by the hint"))
        } else {
            Ok(())
        };
    };
    if i.len() > uat::MAX_INSTRUCTION_LEN {
        return Err(invalid(I, "too long"));
    }
    if dep == 0 {
        return Err(invalid(I, "no hint bit uses an instruction"));
    }
    let decimal =
        !i.is_empty() && i.bytes().all(|b| b.is_ascii_digit()) && (i == "0" || !i.starts_with('0'));
    if dep & uat::NUMBER != 0 && !decimal {
        return Err(invalid(I, "not a decimal N"));
    }
    if dep & uat::COLOUR != 0
        && !(i.len() == 6
            && i.bytes()
                .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b)))
    {
        return Err(invalid(I, "not an RGB colour"));
    }
    if i.is_empty() {
        return Err(invalid(I, "empty"));
    }
    Ok(())
}
