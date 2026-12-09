# Pivoting and Lateral Movement Labs

Pivoting is the skill that separates tool-runners from operators, and it is also the skill most lab environments skip: they give you a foothold and a target on the same segment and call it a chain. These labs are self-contained topologies where the path between you and the objective is the exercise, each teaching a different constraint you will meet on real engagements.

## Lab scenarios

The double-pivot scenario is the core: foothold on a workstation, onward to an internal web server, onward again into a restricted management VLAN, with each hop requiring a different technique because a single approach that works at hop one fails at hop three. The jump box scenario isolates the most common real-world constraint: you have RDP to a bastion and the target is only visible from it, and the lab asks for five different solutions with explicit tradeoffs in detection noise, stability, and OPSEC, because choosing the third-best solution that stays quiet beats the best solution that pages the SOC. The relay constraints scenario enforces SMB signing on targets, which is what an actually-hardened environment looks like, and asks what relay-based movement becomes when the easy wins are closed; the honest answer involves credentials and delegation, not relay tricks, and working through that honestly is the lesson. The DNS-only egress scenario restricts outbound to DNS and asks what movement is realistic and what is fantasy, which is the scenario most often answered dishonestly in red team write-ups.

## Techniques covered per scenario

Port forwarding in its local, remote, and dynamic variants, with attention to when each breaks: dynamic SOCKS chains break on protocol-fragile tools, and knowing which tools survive SOCKS is experimentally learned, not memorized. Living-off-the-land forwarding with native tools versus dedicated binaries, with a detection comparison for each, because the native approach is quieter on disk and louder in process lineage, and that tradeoff is a decision, not a default. Routing discipline throughout: knowing which of your packets go where, verified with captures at each hop, because a tool that silently routes around your tunnel has ruined engagements by making the operator think a port was closed when the traffic simply never arrived.

## Detection matrix

Every lab includes what the defender should see. Proxy and relay usage shows in flow records as new source-destination pairs with odd durations; tunnels through jump hosts show as RDP-session-originated connections the host never made before; SOCKS chains change the TLS fingerprint story. The labs ship the expected telemetry per technique so defenders can build the detections from the same exercises operators train on. Pivoting practice without a detection context teaches bad habits; the habit worth building is knowing your noise as precisely as you know your path.

## Lab build

Topologies run in Docker and lightweight VMs with a build script per scenario and no cloud dependency, so the labs run on a laptop during travel and in air-gapped training environments. Each scenario has a grading walkthrough: the intended solutions, the unintended-but-legitimate ones I discovered while building it, and the telemetry each produces. The unintended solutions are where the teaching value hides, because on engagements the unintended path is the one you will actually use.

## What these labs deliberately exclude

No exploit-chain theater: every scenario assumes a foothold you would realistically have and tests movement, not initial access. No tool worship: scenarios state constraints, not tools, so any operator stack works. And no undetectable-fantasy framing: every technique is paired with its honest detection profile, which is the difference between training operators and training carelessness.

## Scope and authorization

These are offline lab topologies for training on your own hardware; none of the techniques should be pointed at networks without authorization. If you run them for a team, keep the detection matrix in the room with the operators, because the defenders building rules from the same scenarios are half the value.