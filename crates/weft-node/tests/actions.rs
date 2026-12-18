//! The Actions cluster (Core 9.14): endpoint lists, actions, their states
//! and the events a client follows them by.

mod support;

use std::time::Duration;

use support::wire::*;
use support::*;
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::clusters::actions::{
    self as act, ActionDef, ActionError, ActionRequest, ActionState, ActionType, ActionsInfo,
    Command, EndpointList, EndpointListType, attr, event,
};
use weft_node::runtime::ExposeError;
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const AGGREGATOR: (u32, u16) = (0x000E, 2);

const SUNSET: u16 = 0x1001;
const MOTION: u16 = 0x1002;
const WAKEUP: u16 = 0x1003;
const GARDEN: u16 = 0x1004;

fn bits(cs: &[Command]) -> u16 {
    cs.iter().fold(0, |b, c| b | c.bit())
}

fn action(id: u16, ty: ActionType, cs: &[Command], state: ActionState) -> ActionDef {
    ActionDef {
        id,
        name: format!("action {id:#x}"),
        action_type: ty,
        endpoint_list: 0xE001,
        supported: bits(cs),
        state,
        after_disable: ActionState::Inactive,
    }
}

fn room() -> EndpointList {
    EndpointList {
        id: 0xE001,
        name: "living room".into(),
        list_type: EndpointListType::Room,
        endpoints: vec![3, 4],
    }
}

/// The actions of 9.14.8's examples.
fn info() -> ActionsInfo {
    use Command::*;
    ActionsInfo {
        actions: vec![
            // Example 1 and 2: a scene recalled or played.
            action(
                SUNSET,
                ActionType::Scene,
                &[
                    InstantAction,
                    InstantActionWithTransition,
                    StartAction,
                    StartActionWithDuration,
                    StopAction,
                ],
                ActionState::Inactive,
            ),
            // Example 3: a sensor automation that can be paused.
            action(
                MOTION,
                ActionType::Automation,
                &[
                    EnableAction,
                    DisableAction,
                    PauseAction,
                    PauseActionWithDuration,
                    ResumeAction,
                ],
                ActionState::Active,
            ),
            // Example 4: a wake-up routine.
            ActionDef {
                after_disable: ActionState::Active,
                ..action(
                    WAKEUP,
                    ActionType::Sequence,
                    &[
                        EnableAction,
                        EnableActionWithDuration,
                        DisableAction,
                        DisableActionWithDuration,
                        PauseAction,
                        PauseActionWithDuration,
                        StopAction,
                    ],
                    ActionState::Active,
                )
            },
            // Example 5: a scheduled scene.
            action(
                GARDEN,
                ActionType::Automation,
                &[EnableAction, DisableAction, DisableActionWithDuration],
                ActionState::Inactive,
            ),
        ],
        endpoint_lists: vec![room()],
        setup_url: Some("https://bridge.example/Matter/Actions".into()),
        commands: 0,
    }
}

fn host(info: ActionsInfo) -> Endpoint {
    let mut e = Endpoint {
        device_types: vec![AGGREGATOR],
        full_family: true,
        ..Default::default()
    };
    e.clusters.insert(act::ID, act::cluster(info).unwrap());
    e
}

struct Bridge {
    w: World,
    a: usize,
    c: SessionHandle,
    ep: u16,
}

fn bridge() -> Bridge {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let now = w.now;
    let ep = w.node.expose(b"agg", host(info()), now).unwrap();
    Bridge { w, a, c, ep }
}

fn fields(id: u16, invoke: Option<u32>, time: Option<u32>) -> Value {
    let mut m = vec![Element::new(Tag::Context(0), Value::Unsigned(id.into()))];
    if let Some(i) = invoke {
        m.push(Element::new(Tag::Context(1), Value::Unsigned(i.into())));
    }
    if let Some(t) = time {
        m.push(Element::new(Tag::Context(2), Value::Unsigned(t.into())));
    }
    Value::Structure(m)
}

impl Bridge {
    fn invoke(&mut self, c: Command, id: u16, invoke: Option<u32>, time: Option<u32>) -> Status {
        let r = self.w.invoke_at(
            self.a,
            self.c,
            self.ep,
            act::ID,
            c as u32,
            fields(id, invoke, time),
            None,
        );
        match r.unwrap() {
            InvokeResponse::Status(s) => s.status.status,
            other => panic!("{other:?}"),
        }
    }

    fn read(&mut self, attribute: u32) -> Result<Value, Status> {
        self.w.read_at(self.a, self.c, self.ep, act::ID, attribute)
    }

    /// The State of an action, as ActionList reads.
    fn state(&mut self, id: u16) -> u64 {
        let Value::Array(items) = self.read(attr::ACTION_LIST).unwrap() else {
            panic!()
        };
        items
            .iter()
            .find(|i| field(&i.value, 0) == Some(&Value::Unsigned(id.into())))
            .and_then(|i| field(&i.value, 5).cloned())
            .map(u)
            .expect("action listed")
    }

    fn events(&self, ev: u32) -> Vec<Value> {
        self.w
            .node
            .engine
            .events
            .records()
            .filter(|r| r.endpoint == self.ep && r.cluster == act::ID && r.event == ev)
            .map(|r| r.data.clone())
            .collect()
    }

    /// The cluster's data version.
    fn version(&self) -> u32 {
        self.w.node.engine.model.endpoints[&self.ep].clusters[&act::ID]
            .instance
            .data_version
    }
}

fn u(v: Value) -> u64 {
    match v {
        Value::Unsigned(n) => n,
        v => panic!("unsigned: {v:?}"),
    }
}

fn field(v: &Value, n: u8) -> Option<&Value> {
    let Value::Structure(m) = v else { return None };
    m.iter()
        .find(|e| e.tag == Tag::Context(n))
        .map(|e| &e.value)
}

fn state_changed(id: u16, invoke: u32, s: ActionState) -> Value {
    act::state_changed(id, invoke, s)
}

const INACTIVE: u64 = 0;
const ACTIVE: u64 = 1;
const PAUSED: u64 = 2;
const DISABLED: u64 = 3;

// The attributes: the actions with their fields, the endpoint lists, the
// https SetupURL; AcceptedCommandList is the commands the actions list.
// req: CORE-9.14.1-001, CORE-9.14.4.1-001, CORE-9.14.4.6-001, CORE-9.14.4.6-002, CORE-9.14.4.6-003, CORE-9.14.4.6-004, CORE-9.14.4.6-005, CORE-9.14.4.6-006, CORE-9.14.4.7-001, CORE-9.14.4.7-002, CORE-9.14.4.7-003, CORE-9.14.4.7-004, CORE-9.14.5.1-001, CORE-9.14.5.2-001, CORE-9.14.5.3-001, CORE-9.14.5.3-002, CORE-9.14.5.3-003, CORE-9.14.6-001
#[test]
fn the_actions_and_endpoint_lists_are_read() {
    let mut b = bridge();
    assert_eq!(u(b.read(0xFFFD).unwrap()), 1);
    let Value::Array(actions) = b.read(attr::ACTION_LIST).unwrap() else {
        panic!()
    };
    assert_eq!(actions.len(), 4);
    let sunset = &actions[0].value;
    assert_eq!(field(sunset, 0), Some(&Value::Unsigned(SUNSET.into())));
    assert_eq!(
        field(sunset, 1),
        Some(&Value::Utf8(format!("action {SUNSET:#x}")))
    );
    assert_eq!(field(sunset, 2), Some(&Value::Unsigned(1)));
    assert_eq!(field(sunset, 3), Some(&Value::Unsigned(0xE001)));
    assert_eq!(field(sunset, 4), Some(&Value::Unsigned(0x1F)));
    assert_eq!(field(sunset, 5), Some(&Value::Unsigned(INACTIVE)));
    let Value::Array(lists) = b.read(attr::ENDPOINT_LISTS).unwrap() else {
        panic!()
    };
    assert_eq!(lists.len(), 1);
    let l = &lists[0].value;
    assert_eq!(field(l, 0), Some(&Value::Unsigned(0xE001)));
    assert_eq!(field(l, 1), Some(&Value::Utf8("living room".into())));
    assert_eq!(field(l, 2), Some(&Value::Unsigned(1)));
    assert_eq!(
        field(l, 3),
        Some(&Value::Array(vec![
            Element::anonymous(Value::Unsigned(3)),
            Element::anonymous(Value::Unsigned(4)),
        ]))
    );
    assert_eq!(
        b.read(attr::SETUP_URL),
        Ok(Value::Utf8("https://bridge.example/Matter/Actions".into()))
    );
    // Every command some action lists, and only those.
    let Value::Array(accepted) = b.read(0xFFF9).unwrap() else {
        panic!()
    };
    let accepted: Vec<u64> = accepted.into_iter().map(|e| u(e.value)).collect();
    assert_eq!(accepted, (0..=0x0B).collect::<Vec<u64>>());
}

// Only the grouping: no actions, no commands.
// req: CORE-9.14-001
#[test]
fn a_node_may_expose_only_the_grouping_of_endpoints() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let now = w.now;
    let only = ActionsInfo {
        endpoint_lists: vec![room()],
        ..Default::default()
    };
    let ep = w.node.expose(b"agg", host(only), now).unwrap();
    assert_eq!(
        w.read_at(a, c, ep, act::ID, attr::ACTION_LIST),
        Ok(Value::Array(vec![]))
    );
    let Value::Array(lists) = w.read_at(a, c, ep, act::ID, attr::ENDPOINT_LISTS).unwrap() else {
        panic!()
    };
    assert_eq!(lists.len(), 1);
    assert_eq!(
        w.read_at(a, c, ep, act::ID, 0xFFF9),
        Ok(Value::Array(vec![]))
    );
    assert_eq!(
        w.read_at(a, c, ep, act::ID, attr::SETUP_URL),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
}

// What the application defines is checked: unique IDs, endpoint lists
// that exist, CommandBits without reserved bits, the commands the server
// accepts, names and an https SetupURL within their constraints.
// req: CORE-9.14.4.6-007, CORE-9.14.5.1-001, CORE-9.14.5.2-001, CORE-9.14.5.3-002, CORE-9.14.6-001
#[test]
fn malformed_actions_are_refused() {
    let ok = info();
    assert!(act::cluster(ok.clone()).is_ok());
    let bad = |f: &dyn Fn(&mut ActionsInfo)| {
        let mut i = info();
        f(&mut i);
        act::cluster(i).is_err()
    };
    assert!(bad(&|i| i.actions[1].id = SUNSET));
    assert!(bad(&|i| i.endpoint_lists.push(room())));
    assert!(bad(&|i| i.actions[0].endpoint_list = 0xE002));
    assert!(bad(&|i| i.actions[0].supported |= 0x1000));
    assert!(bad(&|i| i.commands = Command::InstantAction.bit()));
    assert!(bad(&|i| i.actions[0].name = "x".repeat(33)));
    assert!(bad(&|i| i.endpoint_lists[0].name = "é".repeat(65)));
    assert!(bad(&|i| i.endpoint_lists[0].endpoints = vec![1; 257]));
    assert!(bad(&|i| i.setup_url = Some("http://bridge.example/".into())));
    assert!(bad(
        &|i| i.setup_url = Some(format!("https://{}", "a".repeat(505)))
    ));
    assert!(bad(&|i| i.actions[2].after_disable = ActionState::Paused));
    // Later changes are held to the commands the server accepts.
    let mut b = bridge();
    let now = b.w.now;
    let mut more = info().actions;
    more.push(action(
        0x2000,
        ActionType::Other,
        &[Command::InstantAction],
        ActionState::Inactive,
    ));
    assert!(
        b.w.node
            .set_actions(b"agg", more, vec![room()], now)
            .is_ok()
    );
    let mut wild = info().actions;
    wild[0].endpoint_list = 7;
    assert!(matches!(
        b.w.node.set_actions(b"agg", wild, vec![room()], now),
        Err(ExposeError::Actions(_))
    ));
}

// An unknown ActionID is NOT_FOUND; a command the action does not list,
// or one that does not apply in its state, is INVALID_COMMAND.
// req: CORE-9.14.6-002, CORE-9.14.6-003, CORE-9.14.6-004
#[test]
fn commands_are_checked_against_the_action() {
    let mut b = bridge();
    use Command::*;
    assert_eq!(
        b.invoke(InstantAction, 0x7777, None, None),
        Status::NOT_FOUND
    );
    assert_eq!(
        b.invoke(PauseAction, SUNSET, None, None),
        Status::INVALID_COMMAND
    );
    // Not in the state the command applies to.
    assert_eq!(
        b.invoke(StopAction, SUNSET, None, None),
        Status::INVALID_COMMAND
    );
    assert_eq!(
        b.invoke(ResumeAction, MOTION, None, None),
        Status::INVALID_COMMAND
    );
    // A missing mandatory field.
    let r = b.w.invoke_at(
        b.a,
        b.c,
        b.ep,
        act::ID,
        StartActionWithDuration as u32,
        fields(SUNSET, None, None),
        None,
    );
    assert!(matches!(
        r,
        Some(InvokeResponse::Status(s)) if s.status.status == Status::INVALID_COMMAND
    ));
    assert_eq!(b.state(SUNSET), INACTIVE);
    // InvokeID is the client's to choose, or to leave out.
    assert_eq!(b.invoke(StartAction, SUNSET, None, None), Status::SUCCESS);
    assert_eq!(b.state(SUNSET), ACTIVE);
    assert_eq!(
        b.invoke(StopAction, SUNSET, Some(u32::MAX), None),
        Status::SUCCESS
    );
    assert_eq!(b.state(SUNSET), INACTIVE);
}

// Each command leaves the action in its state, and the application hears
// of each.
// req: CORE-9.14.6.1-001, CORE-9.14.6.3-001, CORE-9.14.6.5-001, CORE-9.14.6.6-001, CORE-9.14.6.8-001, CORE-9.14.6.9-001, CORE-9.14.6.11-001
#[test]
fn each_command_leaves_its_state() {
    let mut b = bridge();
    use Command::*;
    b.w.node.take_action_requests();
    let v0 = b.version();
    assert_eq!(b.invoke(StartAction, SUNSET, None, None), Status::SUCCESS);
    assert_eq!(b.state(SUNSET), ACTIVE);
    assert_eq!(b.version(), v0 + 1);
    assert_eq!(b.invoke(InstantAction, SUNSET, None, None), Status::SUCCESS);
    assert_eq!(b.state(SUNSET), INACTIVE);
    // Instant leaves Inactive as it was: no change, no new version.
    let v1 = b.version();
    assert_eq!(b.invoke(InstantAction, SUNSET, None, None), Status::SUCCESS);
    assert_eq!(b.version(), v1);
    assert_eq!(b.invoke(PauseAction, MOTION, None, None), Status::SUCCESS);
    assert_eq!(b.state(MOTION), PAUSED);
    assert_eq!(b.invoke(ResumeAction, MOTION, None, None), Status::SUCCESS);
    assert_eq!(b.state(MOTION), ACTIVE);
    assert_eq!(b.invoke(DisableAction, MOTION, None, None), Status::SUCCESS);
    assert_eq!(b.state(MOTION), INACTIVE);
    assert_eq!(b.invoke(EnableAction, MOTION, None, None), Status::SUCCESS);
    assert_eq!(b.state(MOTION), ACTIVE);
    assert_eq!(b.invoke(PauseAction, WAKEUP, None, None), Status::SUCCESS);
    assert_eq!(b.invoke(StopAction, WAKEUP, None, None), Status::SUCCESS);
    assert_eq!(b.state(WAKEUP), INACTIVE);
    let reqs = b.w.node.take_action_requests();
    let ep = b.ep;
    assert_eq!(reqs.len(), 9);
    assert_eq!(
        reqs[0],
        (
            ep,
            ActionRequest::Invoked {
                action: SUNSET,
                command: StartAction,
                time: None,
                state: ActionState::Active,
            }
        )
    );
    assert_eq!(
        reqs[8],
        (
            ep,
            ActionRequest::Invoked {
                action: WAKEUP,
                command: StopAction,
                time: None,
                state: ActionState::Inactive,
            }
        )
    );
    assert!(b.w.node.take_action_requests().is_empty());
}

// The "With…" commands: Active for the transition, then Inactive; Active
// for the duration, then Inactive; Paused, then Active; Active, then
// Disabled; Disabled, then what the action returns to.
// req: CORE-9.14.6.2-001, CORE-9.14.6.2-002, CORE-9.14.6.2-003, CORE-9.14.6.2-004, CORE-9.14.6.4-001, CORE-9.14.6.4-002, CORE-9.14.6.4-003, CORE-9.14.6.7-001, CORE-9.14.6.7-002, CORE-9.14.6.7-003, CORE-9.14.6.10-001, CORE-9.14.6.10-002, CORE-9.14.6.10-003, CORE-9.14.6.12-001, CORE-9.14.6.12-002, CORE-9.14.6.12-003
#[test]
fn timed_commands_change_state_when_their_time_ends() {
    let mut b = bridge();
    use Command::*;
    b.w.node.take_action_requests();
    // 5 s transition.
    assert_eq!(
        b.invoke(InstantActionWithTransition, SUNSET, None, Some(50)),
        Status::SUCCESS
    );
    assert_eq!(b.state(SUNSET), ACTIVE);
    b.w.advance(Duration::from_millis(4900));
    assert_eq!(b.state(SUNSET), ACTIVE);
    b.w.advance(Duration::from_millis(200));
    assert_eq!(b.state(SUNSET), INACTIVE);
    assert_eq!(
        b.invoke(StartActionWithDuration, SUNSET, None, Some(60)),
        Status::SUCCESS
    );
    b.w.advance(Duration::from_secs(59));
    assert_eq!(b.state(SUNSET), ACTIVE);
    b.w.advance(Duration::from_secs(2));
    assert_eq!(b.state(SUNSET), INACTIVE);
    assert_eq!(
        b.invoke(PauseActionWithDuration, MOTION, None, Some(600)),
        Status::SUCCESS
    );
    assert_eq!(b.state(MOTION), PAUSED);
    b.w.advance(Duration::from_secs(601));
    assert_eq!(b.state(MOTION), ACTIVE);
    assert_eq!(b.invoke(DisableAction, WAKEUP, None, None), Status::SUCCESS);
    assert_eq!(
        b.invoke(EnableActionWithDuration, WAKEUP, None, Some(30)),
        Status::SUCCESS
    );
    assert_eq!(b.state(WAKEUP), ACTIVE);
    b.w.advance(Duration::from_secs(31));
    assert_eq!(b.state(WAKEUP), DISABLED);
    // The wake-up routine comes back Active; the garden scene Inactive.
    assert_eq!(
        b.invoke(DisableActionWithDuration, WAKEUP, None, Some(172_800)),
        Status::SUCCESS
    );
    assert_eq!(
        b.invoke(DisableActionWithDuration, GARDEN, None, Some(100)),
        Status::SUCCESS
    );
    assert_eq!(b.state(WAKEUP), DISABLED);
    assert_eq!(b.state(GARDEN), DISABLED);
    // Disabled: no starting.
    assert_eq!(
        b.invoke(PauseAction, WAKEUP, None, None),
        Status::INVALID_COMMAND
    );
    b.w.advance(Duration::from_secs(101));
    assert_eq!(b.state(GARDEN), INACTIVE);
    assert_eq!(b.state(WAKEUP), DISABLED);
    b.w.advance(Duration::from_secs(172_800));
    assert_eq!(b.state(WAKEUP), ACTIVE);
    let ended: Vec<_> =
        b.w.node
            .take_action_requests()
            .into_iter()
            .filter_map(|(_, r)| match r {
                ActionRequest::Ended {
                    action,
                    command,
                    state,
                } => Some((action, command, state)),
                _ => None,
            })
            .collect();
    assert_eq!(
        ended,
        vec![
            (SUNSET, InstantActionWithTransition, ActionState::Inactive),
            (SUNSET, StartActionWithDuration, ActionState::Inactive),
            (MOTION, PauseActionWithDuration, ActionState::Active),
            (WAKEUP, EnableActionWithDuration, ActionState::Disabled),
            (GARDEN, DisableActionWithDuration, ActionState::Inactive),
            (WAKEUP, DisableActionWithDuration, ActionState::Active),
        ]
    );
    // A later command cancels the timed change.
    assert_eq!(
        b.invoke(StartActionWithDuration, SUNSET, None, Some(10)),
        Status::SUCCESS
    );
    assert_eq!(b.invoke(StartAction, SUNSET, None, None), Status::SUCCESS);
    b.w.advance(Duration::from_secs(11));
    assert_eq!(b.state(SUNSET), ACTIVE);
}

// StateChanged follows each change of state while the most recent command
// gave an InvokeID, and carries that InvokeID; a command without one
// silences them.
// req: CORE-9.14.6-005, CORE-9.14.6-006, CORE-9.14.7.1-001, CORE-9.14.7.1-002, CORE-9.14.7.1-003, CORE-9.14.7.1-004, CORE-9.14.7.1-005
#[test]
fn state_changes_are_reported_to_the_invoking_client() {
    let mut b = bridge();
    use ActionState::*;
    use Command::*;
    assert_eq!(
        b.invoke(InstantActionWithTransition, SUNSET, Some(1), Some(10)),
        Status::SUCCESS
    );
    b.w.advance(Duration::from_secs(2));
    assert_eq!(
        b.events(event::STATE_CHANGED),
        vec![
            state_changed(SUNSET, 1, Active),
            state_changed(SUNSET, 1, Inactive),
        ]
    );
    // Without an InvokeID: nothing.
    assert_eq!(b.invoke(StartAction, SUNSET, None, None), Status::SUCCESS);
    assert_eq!(b.events(event::STATE_CHANGED).len(), 2);
    // The most recent command's InvokeID.
    assert_eq!(
        b.invoke(PauseAction, MOTION, Some(7), None),
        Status::SUCCESS
    );
    assert_eq!(
        b.invoke(ResumeAction, MOTION, Some(8), None),
        Status::SUCCESS
    );
    let evs = b.events(event::STATE_CHANGED);
    assert_eq!(
        evs[2..],
        [
            state_changed(MOTION, 7, Paused),
            state_changed(MOTION, 8, Active)
        ]
    );
    // A change the application makes is reported with it too.
    let now = b.w.now;
    b.w.node
        .set_action_state(b"agg", MOTION, Inactive, now)
        .unwrap();
    assert_eq!(
        b.events(event::STATE_CHANGED).last(),
        Some(&state_changed(MOTION, 8, Inactive))
    );
    assert_eq!(b.state(MOTION), INACTIVE);
    assert!(matches!(
        b.w.node.set_action_state(b"agg", 0x7777, Inactive, now),
        Err(ExposeError::NoAction)
    ));
}

// ActionFailed: a command that cuts a transition short interrupts it, and
// the application reports failures; each carries the most recent
// InvokeID and the state the action is left in.
// req: CORE-9.14.7.2-001, CORE-9.14.7.2-002, CORE-9.14.7.2-003, CORE-9.14.7.2-004, CORE-9.14.7.2-005, CORE-9.14.7.2-006
#[test]
fn failures_are_reported_to_the_invoking_client() {
    let mut b = bridge();
    use ActionState::*;
    use Command::*;
    // 9.14.7.2's example: a transition interrupted by an InstantAction.
    assert_eq!(
        b.invoke(InstantActionWithTransition, SUNSET, Some(1), Some(50)),
        Status::SUCCESS
    );
    b.w.advance(Duration::from_secs(1));
    assert_eq!(
        b.invoke(InstantAction, SUNSET, Some(2), None),
        Status::SUCCESS
    );
    assert_eq!(
        b.events(event::ACTION_FAILED),
        vec![act::action_failed(
            SUNSET,
            2,
            Inactive,
            ActionError::Interrupted
        )]
    );
    assert_eq!(
        b.events(event::STATE_CHANGED),
        vec![
            state_changed(SUNSET, 1, Active),
            state_changed(SUNSET, 2, Inactive),
        ]
    );
    // The interrupted transition does not come back.
    b.w.advance(Duration::from_secs(10));
    assert_eq!(b.events(event::STATE_CHANGED).len(), 2);
    // The application reports a failure.
    assert_eq!(
        b.invoke(StartAction, SUNSET, Some(3), None),
        Status::SUCCESS
    );
    let now = b.w.now;
    b.w.node
        .action_failed(b"agg", SUNSET, Inactive, ActionError::Unknown, now)
        .unwrap();
    assert_eq!(
        b.events(event::ACTION_FAILED).last(),
        Some(&act::action_failed(
            SUNSET,
            3,
            Inactive,
            ActionError::Unknown
        ))
    );
    assert_eq!(
        b.events(event::STATE_CHANGED).last(),
        Some(&state_changed(SUNSET, 3, Inactive))
    );
    // Without an InvokeID nobody is told.
    assert_eq!(b.invoke(StartAction, SUNSET, None, None), Status::SUCCESS);
    let n = b.events(event::ACTION_FAILED).len();
    let now = b.w.now;
    b.w.node
        .action_failed(b"agg", SUNSET, Inactive, ActionError::Interrupted, now)
        .unwrap();
    assert_eq!(b.events(event::ACTION_FAILED).len(), n);
    assert_eq!(b.state(SUNSET), INACTIVE);
}

// The application changes its actions: an action the cluster has keeps
// its state; a new one starts in its own.
// req: CORE-9.14.5.1-001, CORE-9.14.5.2-001
#[test]
fn changed_actions_keep_their_state() {
    let mut b = bridge();
    assert_eq!(
        b.invoke(Command::StartAction, SUNSET, None, None),
        Status::SUCCESS
    );
    let v = b.version();
    let now = b.w.now;
    let mut actions = info().actions;
    actions.remove(1);
    actions.push(action(
        0x2000,
        ActionType::Notification,
        &[Command::InstantAction],
        ActionState::Paused,
    ));
    let mut lists = vec![room()];
    lists[0].endpoints.push(5);
    b.w.node.set_actions(b"agg", actions, lists, now).unwrap();
    assert_eq!(b.version(), v + 1);
    assert_eq!(b.state(SUNSET), ACTIVE);
    assert_eq!(b.state(0x2000), PAUSED);
    let Value::Array(items) = b.read(attr::ACTION_LIST).unwrap() else {
        panic!()
    };
    assert_eq!(items.len(), 4);
    assert_eq!(
        b.invoke(Command::PauseAction, MOTION, None, None),
        Status::NOT_FOUND
    );
}
