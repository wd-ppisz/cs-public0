# IP intelligence on public0

This independent IPv4 policy complements qualified Suricata exploit signatures.
It does not restart Suricata, alter NFQUEUE, acknowledge inspection history, or
replace the existing exploit ruleset. Its owned `bridge cs_public0_ioc` table
matches both input and output bridge names `public0`, at priority `-250`.
Other bridges and host-local traffic are outside this scope.

| Source | Installed policy |
| --- | --- |
| IPInsights | Detection only, low severity; never the only input to an automatic DROP (see the scan detector below) |
| IPsum level 3 | Drop only an initial inbound TCP SYN from a listed source to an explicitly protected network |
| Spamhaus DROP | The same initial inbound TCP SYN policy; includes the former EDROP dataset |
| ThreatFox | Detection only; retain source receipts and indicator context. VM egress is never blocked by IP reputation |
| FireHOL level 1 | Detection context; not a broad automatic DROP policy |
| OTX subscribed pulses | Optional detection context with a separately configured API key |

Aggregated list counts are not independent proofs of maliciousness. Reputation
can produce false positives. The configured owned networks are excluded, as are
IPv6 and special-use IPv4 ranges. A prefix overlapping an owned network is
excluded as a whole. ThreatFox indicators below confidence 75 and IP indicators
last seen more than seven days ago are rejected. Its domains are retained as
context; the IP observer does not claim DNS or TLS coverage from them.

The Feodo Tracker list is retired in v8. Its recommended blocklist was last
updated on 4 March 2026 and held one address in November 2026, so a fresh
publication never arrived. ThreatFox `botnet_cc` IP indicators cover the same
botnet C2 detection. An installed configuration may still name `feodo`, because
its bytes and the updater state are pinned. The updater accepts the name there,
never fetches or reports the source and drops its retained receipts. A retired
source cannot be required.

## Direction contract after INC-2026-11-09

The withdrawn v3 updater matched source or destination addresses without proving
who initiated the connection. IPInsights contained public resolver addresses,
including `1.1.1.1` and `8.8.8.8`, so source-only blocking also dropped legitimate
replies. Keep that deployment withdrawn. The immutable v5 to v9 bundles retain
the v4 `ingress-syn-only-v2`: `ip daddr @protected ip saddr @incoming tcp flags &
(fin | syn | rst | ack) == syn`. Both bridge names must still be `public0`.

Only Spamhaus and IPsum contribute to `incoming`. `outgoing` and `c2_ports`
remain empty and have no DROP expressions. TCP SYN/ACK, ACK/data and RST,
UDP, ICMP, traffic to unprotected destinations, and VM-initiated traffic pass
this reputation layer. A missing conntrack entry is not evidence of initiation:
the policy requires the initial SYN in the current packet. UDP/ICMP initiator
tracking and broad source blocking are intentionally outside this contract.
No conntrack module or Suricata restart is introduced by this change.

### Scan detector (ADR-067)

The separate scan detector reads any IOC list of this updater, IPInsights
included, as one of the conditions that turn observed scanning behaviour (many
distinct failed target/port pairs from one source) into a temporary block. A list
entry alone never qualifies an address. Its own table `bridge cs_public0_scan`
(priority -245, after this table) drops only the initial inbound SYN of a blocked
source, and only in `enforce` mode. This contract and the `incoming` set are
unchanged. See [scan-detector.md](scan-detector.md).

## Retrieval and expiry

Use the canonical HTTPS endpoints in the program. Redirects, environment
proxies, executable provider rules, malformed rows, excessive downloads and
overbroad public prefixes are refused. GitHub lists are fetched by an immutable
commit after verifying the publication time. HTTP completion time, publication
time, content hash, indicator count and result are recorded independently.
API keys are supplied through systemd credentials, never command-line arguments
or source files. Use the existing abuse.ch key for ThreatFox.

The scheduler runs every five minutes but respects provider intervals of at
least one hour. Failed attempts also count
towards that interval. Spamhaus explicitly requires at least an hour between
automated downloads. A source growing by more than 50 percent, above a small
initial threshold, requires investigation while its last good nonempty snapshot
is still valid. An empty or expired snapshot cannot pin that growth ceiling
indefinitely; recovery still passes the same parser, size and address guards.
Retrieval receipts and cache are persisted before policy construction, and the
apply intent is persisted before kernel operations. A killed process therefore
cannot erase the provider retry interval or claim a completed deployment. The
updater has a 3 GiB cgroup limit, sized for the full fresh-download/apply cycle,
including child processes; the smaller isolated subset alone is not sizing proof.

A publication is accepted until it reaches the source's maximum age, measured
from `Last-Modified` or the GitHub commit time. Spamhaus may be seven days old,
IPsum and FireHOL four days, IPInsights and OTX three days. Spamhaus DROP often
has no release from Thursday to Monday (95 h and 87 h in December 2026) and
paused for more than four days over Christmas 2026; its netblocks change slowly,
so such a list is still enforced. ThreatFox has no publication time: its API snapshot is
valid for one day, the bound of the domain catalog (`dns_ioc.DomainCatalog`)
shared by the passive DNS reader and the flow probe's D7 detector. Every run
recomputes the expiry of retained receipts from the installed policy, so a
changed age applies at once to the last good copy, exactly as a new download of
the same publication would; a receipt is never extended beyond that.

Each response is bounded at 16 MiB, except ThreatFox at 64 MiB. Its API returns
seven days of indicators of every type (also URLs and file hashes) in one JSON
document, which reached 16.1 MiB and 18,027 rows on 27 November 2026 and was
then refused on every sensor. The seven-day window stays, because the passive
DNS reader reports it as the maximum indicator age. At 64 MiB the response stays
below the 100,000-row parser bound, and parsing it needs well under the 3 GiB
unit limit (about 110 MiB for the 16 MiB response).

The first apply requires fresh IPInsights, IPsum, Spamhaus and ThreatFox data.
Later retrieval errors retain each last good source only until its expiry;
expired sources are excluded from the next candidate. The kernel elements
also have timeouts, at most an hour and bounded by the contributing sources'
remaining validity. Thus a stopped updater cannot leave permanent IP bans.
The eight existing exploit DROP rules have their independent lifecycle.

Only a blocking source with more than 20 minutes remaining contributes to a
new kernel candidate. A nearly expired source stays available for detection
until expiry, but cannot shorten another source's installed protection to a
few seconds. Content, source-version receipts and TTL use the same eligibility
rule. The shared TTL is bounded by the earliest contributing expiry minus a
300-second apply reserve, with a one-hour maximum. Policy construction and
syntax checking must finish within 210 seconds; native apply has a 90-second
timeout. The expiry receipt starts before apply, so readback time cannot make
the reported kernel lifetime longer than the actual transaction permits.

Migrate an initialized v4 installation explicitly to a fresh immutable v5
directory. The operator migration keeps the original bundle, provider cache,
SQLite database, cursor and counters, and changes the updater unit plus the
DNS parser attestation and its config pin. It does not fetch lists or restart
packet capture. A partial committed migration leaves both consumer timers
stopped for inspection. A successful migration resumes them and requires a
natural updater cycle and effective kernel readback before acceptance.

A compatible successor keeps the kernel owner, rule expressions, configuration
and state schema; v6 only changes source ages, v7 only the ThreatFox response
bound, v8 only retires Feodo (a rollback to v7 resumes its refused attempts,
without effect on policy) and v9 only raises the Spamhaus age to seven days.
Install it into a new directory
with `cs_public0_ip_predecessor: {bundle: <old directory>, pins: <old hashes>}`.
The playbook then requires the exact predecessor bytes, the installed updater
unit running that predecessor without drop-ins, and, if the kernel table
exists, the same owner. The table, its elements, counters and the provider
cache stay in place, so inbound DROP is not interrupted; the next timer run
uses the new path. Without a table (a predecessor that never applied) the
successor creates it on its first apply, as the predecessor would have. The predecessor directory is kept for rollback and for consumers that
attest its parser, such as the DNS reader. A predecessor does not revalidate
retained receipts: after a rollback to v5 they keep the expiry computed by v6
until their next successful download. From v6 on, each version recomputes them
on its first run, so a rollback from v9 to v8 restores the four-day Spamhaus
limit at once. To restore shorter ages than the predecessor's,
install a successor with those ages instead. A different kernel contract
still requires the contained migration above.

An update is one native nft transaction. It flushes only the four owned sets,
repopulates them and preserves the chains and named counters. Check syntax
before apply, then verify table ownership, exact rule expressions, set types,
expiry policy and the actual kernel members. An unknown outcome is retried by
an idempotent set replacement, without restarting a packet sensor.

## Observation and monitoring

`policy_inventory.py` publishes exact SID/revision/message/CVE rows from the
managed ruleset only when its bytes agree with release and controller state.
Sensor activity and inventory freshness are separate checks. Existing KEV/EPSS
receipts expose decision time; older receipts did not record HTTP completion,
so that historical timestamp is explicitly unknown rather than inferred from
filesystem mtime.

The IP updater records feed download/freshness/counts, the last successful
kernel transaction and named DROP counters. It can also publish a bounded
`cs-public0-egress-ioc-v3` file for the independently upgraded EVE observer.
It contains per-source packed IPv4 intervals (zlib/base64, no address expansion),
upstream SHA256, retrieval/expiry times and the source's detect/inbound policy.
The observer bounds the file at 4 MiB and all sources together at one million
intervals, validates decompression size, ordering, overlap and trailing data,
and uses binary search. Upgrade the observer to an explicitly reviewed immutable
bundle supporting the format before publishing it. Project release versions,
local bundle directory names and IOC schema versions are separate identifiers.
Preserve the database, cursor and log history. In classification revision 2 an
IPInsights-only match is low-severity `reputation` context for a qualified ingress
flow, with `enforcement=none`; it is not evidence of scanning. IPInsights-only
egress and unknown-direction candidates are omitted after flow correlation.
Independently qualified signatures and other IOC sources retain their evidence.
A reputation match is an observation, not proof of compromise. The generated
snapshot time is distinct from each upstream feed's publication time in the
updater state. The snapshot contains no secret or tenant identifier.

If EVE only emits alert/flow/stats, domains in ThreatFox/OTX do not establish
domain detection. Release 1.1 provides a separately activated [passive DNS IOC
module](dns-ioc.md) for ThreatFox. TLS payload inspection and DNS RPZ/sinkholing
remain outside that module. Full IPv6 and physical capacity/latency testing also
remain separate; passing the private fixture does not close G6.

## Acceptance

Run parser and expiry tests, then a private network fixture with real bridge
forwarding, initial inbound SYN DROP, legitimate outgoing/reply packets, list replacement, failed
transactions and kernel expiry without an updater. Exercise the full current
IPInsights size in that private namespace before a production canary. Verify
the production sensor identity and existing rule hash before and after each
host installation. Install one explicit target at a time through
`ansible/ip-intelligence.yml` with exact configuration bytes and source hashes.
Use `--preview` only to retrieve/validate data without nft operations.

## CISA coverage is not the number of DROP rules

CISA KEV is a catalog of exploited CVEs, not a Suricata rule feed. A CVE may
have no applicable signature or several SIDs. The retained 2026-11-06 catalog
contained 1,769 CVEs. The installed replay corpus tested only eight synthetic
attack cases and ten benign cases; it does not prove full-CVE exploitation or
full KEV coverage. The latest qualification produced nine SID results: four
passed and five also matched benign traffic (`BENIGN_MATCH`), so the latter
were not promoted. Four existing baseline SIDs plus those four admitted SIDs
gave eight active DROP rules in that dated operator deployment, not a fixed
release-wide count. Remaining signatures kept their existing ALERT action.

Promotion also requires KEV membership, EPSS >= 0.1, matching engine/rules/corpus
identities and complete loss-free replay accounting. The configured batch
limit is four new SIDs per controller decision. Increasing that limit cannot
replace missing positive/benign packet fixtures. Physical acceptance G6 stays
open and is separate from these offline tests.
