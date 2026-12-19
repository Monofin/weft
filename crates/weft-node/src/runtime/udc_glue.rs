//! User Directed Commissioning from the node's side (Core 5.3): the
//! node, while commissionable, rings a Commissioner's door bell and
//! follows what the Commissioner declares back.

use weft_crypto::PbkdfParams;
use weft_crypto::spake2p::VerifierValues;
use weft_dnssd::matter::CommissionableTxt;
use weft_onboarding::Passcode;

use super::*;
use crate::udc::{
    self, COMMISSIONER_DECLARATION, CommissioneeEvent, IdentificationDeclaration, UdcError,
};

impl<St: Store> Node<St> {
    /// Sends an IdentificationDeclaration to the Commissioner at `to`
    /// (an address and the port of its `_matterd._udp` service), with the
    /// fields of `d` the application set. The instance name, and what lets
    /// the Commissioner skip discovery (port, vendor and product, name,
    /// device type, pairing hint and instruction, rotating ID), come from
    /// the node's own Commissionable Node service (5.3.5.1.1). Sent
    /// without acknowledgement and retried up to 4 times
    /// (CORE-5.3.4-001, -003), within the rate limit.
    pub fn udc_identify(
        &mut self,
        to: SocketAddr,
        mut d: IdentificationDeclaration,
        now: Instant,
    ) -> Result<(), UdcError> {
        let s = self
            .advertised()
            .into_iter()
            .find(|s| s.service == "_matterc._udp")
            .ok_or(UdcError::NotCommissionable)?;
        let t = CommissionableTxt::parse(&s.txt);
        d.instance_name = s.instance.clone();
        d.port.get_or_insert(s.port);
        if let Some(vp) = t.vendor_product {
            d.vendor_id.get_or_insert(vp.vendor_id);
            if let Some(p) = vp.product_id {
                d.product_id.get_or_insert(p);
            }
        }
        if d.device_name.is_none() {
            d.device_name = t.device_name;
        }
        if d.device_type.is_none() {
            d.device_type = t.device_type;
        }
        if d.pairing_hint.is_none() {
            d.pairing_hint = t.pairing_hint;
        }
        if d.pairing_instruction.is_none() {
            d.pairing_instruction = t.pairing_instruction;
        }
        if d.rotating_device_id.is_none() {
            d.rotating_device_id = t
                .rotating_id
                .map(|r| r.iter().map(|b| format!("{b:02X}")).collect());
        }
        let p = self.udc.identify(to, d, now)?;
        self.udc_send(to, &p);
        Ok(())
    }

    fn udc_send(&mut self, to: SocketAddr, payload: &[u8]) {
        let _ = self.sessions.layer().send_sessionless(
            to,
            ProtocolId::USER_DIRECTED_COMMISSIONING,
            udc::IDENTIFICATION_DECLARATION,
            payload,
        );
    }

    /// The user entered the passcode a Commissioner showed: the open
    /// window takes it for PASE, and the Commissioner hears that the node
    /// is ready (CORE-5.3.6.1-004).
    pub fn udc_commissioner_passcode(
        &mut self,
        passcode: u32,
        now: Instant,
    ) -> Result<(), UdcError> {
        let p = Passcode::new(passcode).map_err(|_| UdcError::Passcode)?;
        self.udc
            .awaiting_passcode()
            .ok_or(UdcError::NoCommissioner)?;
        let pbkdf = self
            .core()
            .pase_window()
            .map(|w| w.pbkdf.clone())
            .unwrap_or_else(|| PbkdfParams {
                iterations: 1000,
                salt: b"weft UDC commissioner passcode".to_vec(),
            });
        let verifier = VerifierValues::derive(p.value(), &pbkdf).map_err(|_| UdcError::Passcode)?;
        if !self
            .core()
            .use_passcode(weft_session::PaseWindow { verifier, pbkdf })
        {
            return Err(UdcError::NotCommissionable);
        }
        let (to, payload) = self.udc.ready(now)?;
        self.udc_send(to, &payload);
        let _ = self.pump(now);
        Ok(())
    }

    /// Tells the Commissioner last identified to that the user left the
    /// flow.
    pub fn udc_cancel(&mut self, now: Instant) -> Result<(), UdcError> {
        let (to, payload) = self.udc.cancel(now)?;
        self.udc_send(to, &payload);
        Ok(())
    }

    /// The rate limit, the user's switch and the retry schedule of UDC.
    pub fn udc(&mut self) -> &mut udc::Commissionee {
        &mut self.udc
    }

    /// What Commissioners declared since the last call.
    pub fn take_udc_events(&mut self) -> Vec<CommissioneeEvent> {
        self.udc.take_events()
    }

    /// Takes a datagram if it is a UDC message; whether it was.
    pub(super) fn udc_receive(&mut self, data: &[u8], from: SocketAddr, now: Instant) -> bool {
        let Some((opcode, payload)) = udc::parse(data) else {
            return false;
        };
        if opcode == COMMISSIONER_DECLARATION {
            // Within the rate limit and only while handling is on; any
            // other declaration is dropped.
            let _ = self.udc.receive(payload, from, now);
        }
        true
    }

    /// Sends the retries that are due.
    pub(super) fn udc_retries(&mut self, now: Instant) {
        for (to, _, p) in self.udc.retries.due(now) {
            self.udc_send(to, &p);
        }
    }
}
