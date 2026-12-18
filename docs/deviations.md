# Deviations

In-scope SHOULD requirements that Weft does not follow, with the spec's
intent and the reason.

## A WildcardFilterConfigurationVersion with every WildcardPathFlags (CORE-8.9.2.3-003)

Intent: a client that sets WildcardPathFlags SHOULD also say which
ConfigurationVersion it filtered against, so a server whose configuration
has since changed can ignore stale flags.

Weft's client sends the paths the application gives it and cannot supply
the version itself: only the application knows the server's
ConfigurationVersion (it keeps no attribute cache). Flags without a version
are taken by the server as applying to the current configuration (8.9.2.4),
which is right whenever the application has just read it. The encoder does
the parts it can: it omits zero flags (CORE-8.9.2.3-002) and drops a version
sent without flags (CORE-8.9.2.4-002).
