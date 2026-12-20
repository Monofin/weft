# Deviations

In-scope SHOULD requirements that Weft does not follow, with the spec's
intent and the reason.

None at present.

## Application-chosen: endpoints hidden from one fabric

Not a SHOULD, and not on by default. An application that gives a fabric a
view with `Node::set_hidden` makes the root PartsList (CORE-9.2.8-003), and
a full-family parent's PartsList (CORE-9.2.7.2-002), leave out the hidden
endpoints for that fabric only, so that a bridge can keep a device from one
ecosystem that shows it badly while the others go on using it, without
splitting its single control point into two nodes. Reasoning, including
ConfigurationVersion (one increase per change, for every fabric):
the development notes, "Endpoints hidden from one fabric".
