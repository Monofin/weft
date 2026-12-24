# Deviations

Where Weft does not do what an in-scope requirement asks: recommendations
(SHOULD) it does not follow, with the spec's intent and the reason, and
behaviour an application can turn on that departs from a requirement.

## No MESSAGE_TOO_LARGE report before closing a TCP connection

CORE-4.15.2.3-001 has two parts. When a peer announces a message larger
than the node takes, the node SHALL close the connection, which Weft does
and a test proves. It SHOULD first send a Status Report with
MESSAGE_TOO_LARGE, which Weft does not do.

The intent is to tell the sender why the connection closed. Weft refuses
the message at its length field and never reads it. A Status Report has to
name the exchange it answers, and that is inside the message (encrypted,
for a secure session), so there is nothing to address the report to.
Waiting for the header octets would need a timer that the specification
does not give. The sender sees the connection close.

The matrix has one row for both parts, of level SHALL, so
`cargo xtask trace` counts it as tested.

## Application-chosen: endpoints hidden from one fabric

This departs from two mandatory (SHALL) requirements, for the fabric
concerned only, and never happens by default: without a view the node
follows both. An application that gives a fabric a
view with `Node::set_hidden` makes the root PartsList (CORE-9.2.8-003), and
a full-family parent's PartsList (CORE-9.2.7.2-002), leave out the hidden
endpoints for that fabric only, so that a bridge can keep a device from one
ecosystem that shows it badly while the others go on using it, without
splitting its single control point into two nodes. Reasoning, including
ConfigurationVersion (one increase per change, for every fabric):
the development notes, "Endpoints hidden from one fabric".
