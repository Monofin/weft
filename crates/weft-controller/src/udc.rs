//! User Directed Commissioning, the Commissioner's side (Core 5.3): the
//! Commissioner Discovery service it advertises, the declarations it
//! takes, the passcode dialogs it coordinates, and the declarations it
//! sends back.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Instant;

use weft_crypto::Drbg;
use weft_dnssd::ServiceSpec;
use weft_dnssd::matter::{COMMISSIONER_SERVICE, CommissionerTxt};
use weft_node::udc::{
    self, COMMISSIONER_DECLARATION, CommissionerDeclaration, IDENTIFICATION_DECLARATION,
    IdentificationDeclaration, RateLimit, Retries, UdcError,
};
use weft_onboarding::Passcode;

pub use weft_node::udc::{Handling, error_code};

/// The Commissioner Discovery service (4.3.3) for a Commissioner that
/// takes UDC on `port`.
pub fn commissioner_service(
    instance: &str,
    port: u16,
    txt: &CommissionerTxt,
) -> Option<ServiceSpec> {
    Some(ServiceSpec {
        instance: instance.to_owned(),
        service: COMMISSIONER_SERVICE.to_owned(),
        subtypes: txt.subtypes(),
        port,
        txt: txt.to_txt().ok()?,
    })
}

/// The Commissioner's own passcode for the Commissioner-Generated Passcode
/// feature: a new one each time, or a fixed one the user set, may renew
/// and may turn off (CORE-5.3.5.1.4-001).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PasscodeSource {
    /// A fresh random passcode for each commissioning.
    Dynamic,
    /// The user's fixed passcode.
    Fixed(Passcode),
}

/// The fixed passcode option and the user's controls over it.
#[derive(Clone, Debug)]
pub struct CommissionerPasscodes {
    source: PasscodeSource,
}

impl Default for CommissionerPasscodes {
    fn default() -> Self {
        Self {
            source: PasscodeSource::Dynamic,
        }
    }
}

impl CommissionerPasscodes {
    /// The user sets the fixed passcode.
    pub fn set_fixed(&mut self, passcode: u32) -> Result<(), UdcError> {
        let p = Passcode::new(passcode).map_err(|_| UdcError::Passcode)?;
        self.source = PasscodeSource::Fixed(p);
        Ok(())
    }

    /// The user resets the fixed passcode: a new random one replaces it.
    pub fn reset_fixed(&mut self, drbg: &mut Drbg) -> Passcode {
        let p = Passcode::generate(drbg);
        self.source = PasscodeSource::Fixed(p.clone());
        p
    }

    /// The user turns the fixed passcode off: passcodes are fresh each
    /// time again.
    pub fn disable_fixed(&mut self) {
        self.source = PasscodeSource::Dynamic;
    }

    /// The current setting.
    pub fn source(&self) -> &PasscodeSource {
        &self.source
    }

    /// The passcode to show now.
    pub fn next(&self, drbg: &mut Drbg) -> Passcode {
        match &self.source {
            PasscodeSource::Dynamic => Passcode::generate(drbg),
            PasscodeSource::Fixed(p) => p.clone(),
        }
    }
}

/// A Commissionee that rang, as the Commissioner tracks it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// Where its declaration came from; declarations go back to this
    /// address at the port it named.
    pub from: SocketAddr,
    /// Its last declaration.
    pub declaration: IdentificationDeclaration,
    /// The passcode the Commissioner showed for it, if any.
    pub shown_passcode: Option<Passcode>,
    /// The Commissionee said it is ready with the Commissioner's passcode.
    pub ready: bool,
}

impl Request {
    /// Where CommissionerDeclarations for it go: the sender's address, at
    /// the port in its declaration (CORE-5.3.4-002).
    pub fn reply_to(&self) -> SocketAddr {
        let mut a = self.from;
        if let Some(p) = self.declaration.port {
            a.set_port(p);
        }
        a
    }
}

/// What the Commissioner learns from Commissionees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommissionerEvent {
    /// A Commissionee asks to be commissioned: ask the user.
    Identified {
        /// Its instance name.
        instance: String,
    },
    /// The Commissionee is ready with the passcode this Commissioner
    /// showed: commissioning may start.
    Ready {
        /// Its instance name.
        instance: String,
    },
    /// The Commissionee's user left the flow: dismiss its dialogs.
    Cancelled {
        /// Its instance name.
        instance: String,
    },
}

/// The Commissioner's side of UDC.
pub struct Commissioner {
    /// The rate limit and the user's switch (CORE-5.3.1-002).
    pub limit: RateLimit,
    /// The fixed passcode option.
    pub passcodes: CommissionerPasscodes,
    /// Whether this Commissioner offers its own passcodes (the CP key of
    /// its service).
    pub generates_passcodes: bool,
    /// Retries of CommissionerDeclarations.
    pub retries: Retries,
    requests: BTreeMap<String, Request>,
    events: Vec<CommissionerEvent>,
    counter: u32,
    exchange: u16,
    out: Vec<(SocketAddr, Vec<u8>)>,
}

impl Commissioner {
    /// A Commissioner with message counter and exchange IDs drawn from
    /// `drbg`.
    pub fn new(drbg: &mut Drbg, generates_passcodes: bool) -> Self {
        let mut b = [0u8; 6];
        drbg.generate(&mut b, &[]);
        Self {
            limit: RateLimit::default(),
            passcodes: CommissionerPasscodes::default(),
            generates_passcodes,
            retries: Retries::new(udc::MAX_RETRIES, udc::RETRY_GAP),
            requests: BTreeMap::new(),
            events: Vec::new(),
            counter: u32::from_le_bytes([b[0], b[1], b[2], b[3]]) & 0x0FFF_FFFF,
            exchange: u16::from_le_bytes([b[4], b[5]]),
            out: Vec::new(),
        }
    }

    fn frame(&mut self, opcode: u8, payload: &[u8]) -> Vec<u8> {
        self.counter = self.counter.wrapping_add(1);
        self.exchange = self.exchange.wrapping_add(1);
        udc::frame(self.counter, self.exchange, opcode, payload)
    }

    /// Takes a datagram on the UDC port.
    pub fn receive(
        &mut self,
        datagram: &[u8],
        from: SocketAddr,
        now: Instant,
    ) -> Result<(), UdcError> {
        let (opcode, payload) = udc::parse(datagram).ok_or(UdcError::Malformed)?;
        if opcode != IDENTIFICATION_DECLARATION {
            return Err(UdcError::Malformed);
        }
        // A copy of the same declaration is a retry: not counted, not
        // acted on twice.
        let d = IdentificationDeclaration::decode(payload)?;
        if self
            .requests
            .get(&d.instance_name)
            .is_some_and(|r| r.from == from && r.declaration == d)
        {
            return Ok(());
        }
        self.limit.admit(now)?;
        let instance = d.instance_name.clone();
        if d.cancel_passcode {
            self.requests.remove(&instance);
            self.events.push(CommissionerEvent::Cancelled { instance });
            return Ok(());
        }
        if d.commissioner_passcode && !self.generates_passcodes {
            let r = Request {
                from,
                declaration: d,
                shown_passcode: None,
                ready: false,
            };
            let to = r.reply_to();
            self.requests.insert(instance.clone(), r);
            self.send(
                to,
                CommissionerDeclaration {
                    error_code: Some(error_code::COMMISSIONER_PASSCODE_NOT_SUPPORTED),
                    ..Default::default()
                },
                now,
            )?;
            return Ok(());
        }
        let prev = self.requests.get(&instance).cloned();
        let ready = d.commissioner_passcode && d.commissioner_passcode_ready;
        let r = Request {
            from,
            declaration: d,
            shown_passcode: prev.as_ref().and_then(|p| p.shown_passcode.clone()),
            ready,
        };
        self.requests.insert(instance.clone(), r);
        if ready && prev.is_some_and(|p| p.shown_passcode.is_some()) {
            self.events.push(CommissionerEvent::Ready { instance });
        } else if !ready {
            self.events.push(CommissionerEvent::Identified { instance });
        }
        Ok(())
    }

    /// A Commissionee's request.
    pub fn request(&self, instance: &str) -> Option<&Request> {
        self.requests.get(instance)
    }

    /// Forgets a request, once commissioned or abandoned.
    pub fn finish(&mut self, instance: &str) {
        self.requests.remove(instance);
    }

    /// Whether the Commissioner may put up a passcode input dialog for
    /// the Commissionee: not when it asked for no passcode
    /// (CORE-5.3.5.1.4-004), nor when the passcode is the Commissioner's
    /// own.
    pub fn may_prompt_passcode(&self, instance: &str) -> bool {
        self.requests
            .get(instance)
            .is_some_and(|r| !r.declaration.no_passcode && !r.declaration.commissioner_passcode)
    }

    /// The number of digits to ask for, as the Commissionee said.
    pub fn passcode_length(&self, instance: &str) -> Option<u8> {
        self.requests
            .get(instance)
            .and_then(|r| r.declaration.passcode_length)
    }

    /// Whether commissioning may start: for a Commissioner-generated
    /// passcode, only once the Commissionee said it is ready
    /// (CORE-5.3.5.1.4-008, -009).
    pub fn may_commission(&self, instance: &str) -> bool {
        self.requests
            .get(instance)
            .is_some_and(|r| !r.declaration.commissioner_passcode || r.ready)
    }

    /// The content app vendors that may authenticate the Commissionee:
    /// those of `apps` that grant access to its vendor, further limited to
    /// its TargetAppList when it gave one (CORE-5.3.5.1.2-001).
    pub fn content_app_vendors(&self, instance: &str, apps: &[u16]) -> Vec<u16> {
        let Some(r) = self.requests.get(instance) else {
            return Vec::new();
        };
        let list = &r.declaration.target_apps;
        apps.iter()
            .copied()
            .filter(|v| list.is_empty() || list.iter().any(|t| t.vendor_id == Some(*v)))
            .collect()
    }

    /// The Commissioner showed its passcode input dialog: a Commissionee
    /// that asked to hear of it is told (CORE-5.3.5.1.4-006).
    pub fn passcode_dialog_shown(&mut self, instance: &str, now: Instant) -> Result<(), UdcError> {
        let r = self
            .requests
            .get(instance)
            .ok_or(UdcError::NoCommissioner)?;
        if !r.declaration.cd_upon_passcode_dialog {
            return Ok(());
        }
        let to = r.reply_to();
        self.send(
            to,
            CommissionerDeclaration {
                passcode_dialog_displayed: true,
                ..Default::default()
            },
            now,
        )
    }

    /// No passcode could be had without asking the user, and the
    /// Commissionee asked for no passcode dialog: no dialog is shown, and
    /// the Commissionee is told a passcode is needed, and whether no app
    /// was found for it (CORE-5.3.5.1.4-004, -005).
    pub fn passcode_needed(
        &mut self,
        instance: &str,
        no_apps_found: bool,
        now: Instant,
    ) -> Result<(), UdcError> {
        let r = self
            .requests
            .get(instance)
            .ok_or(UdcError::NoCommissioner)?;
        let to = r.reply_to();
        self.send(
            to,
            CommissionerDeclaration {
                needs_passcode: true,
                no_apps_found,
                ..Default::default()
            },
            now,
        )
    }

    /// Shows the Commissioner's own passcode for a Commissionee that asked
    /// for one, and tells it so with the number of digits
    /// (CORE-5.3.5.1.4-008); commissioning waits for it to be ready.
    pub fn show_passcode(
        &mut self,
        instance: &str,
        qr_code: bool,
        drbg: &mut Drbg,
        now: Instant,
    ) -> Result<Passcode, UdcError> {
        let p = self.passcodes.next(drbg);
        let r = self
            .requests
            .get_mut(instance)
            .ok_or(UdcError::NoCommissioner)?;
        if !r.declaration.commissioner_passcode {
            return Err(UdcError::Exclusive);
        }
        r.shown_passcode = Some(p.clone());
        r.ready = false;
        let to = r.reply_to();
        self.send(
            to,
            CommissionerDeclaration {
                commissioner_passcode: true,
                passcode_length: Some(8),
                qr_code_displayed: qr_code,
                ..Default::default()
            },
            now,
        )?;
        Ok(p)
    }

    /// The Commissioner's user left the flow.
    pub fn cancel(&mut self, instance: &str, now: Instant) -> Result<(), UdcError> {
        let r = self
            .requests
            .remove(instance)
            .ok_or(UdcError::NoCommissioner)?;
        self.send(
            r.reply_to(),
            CommissionerDeclaration {
                cancel_passcode: true,
                ..Default::default()
            },
            now,
        )
    }

    /// Commissioning failed: the Commissionee is told why.
    pub fn error(&mut self, instance: &str, code: u16, now: Instant) -> Result<(), UdcError> {
        let r = self
            .requests
            .get(instance)
            .ok_or(UdcError::NoCommissioner)?;
        let to = r.reply_to();
        self.send(
            to,
            CommissionerDeclaration {
                error_code: Some(code),
                ..Default::default()
            },
            now,
        )
    }

    fn send(
        &mut self,
        to: SocketAddr,
        d: CommissionerDeclaration,
        now: Instant,
    ) -> Result<(), UdcError> {
        let p = d.encode()?;
        self.limit.admit(now)?;
        let f = self.frame(COMMISSIONER_DECLARATION, &p);
        self.retries.sent(to, COMMISSIONER_DECLARATION, p, now);
        self.out.push((to, f));
        Ok(())
    }

    /// When the next retry is due.
    pub fn poll_timeout(&self) -> Option<Instant> {
        self.retries.poll_timeout()
    }

    /// Queues the retries due.
    pub fn handle_timeout(&mut self, now: Instant) {
        for (to, opcode, p) in self.retries.due(now) {
            let f = self.frame(opcode, &p);
            self.out.push((to, f));
        }
    }

    /// The next datagram to send, unacknowledged, over UDP.
    pub fn poll_transmit(&mut self) -> Option<(SocketAddr, Vec<u8>)> {
        (!self.out.is_empty()).then(|| self.out.remove(0))
    }

    /// What happened since the last call.
    pub fn take_events(&mut self) -> Vec<CommissionerEvent> {
        std::mem::take(&mut self.events)
    }
}
