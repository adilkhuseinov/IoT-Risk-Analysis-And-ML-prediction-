# Proposed asset contexts for the Docker lab

The project will examine **smart-home** and **industrial IoT** settings as
two separate *simulated* contexts. The 23 Docker profiles in `lab/profiles.csv`
emulate network services. They do not contain actual camera, controller, or
sensor firmware, and an open port does not establish a device role.

| Context | Candidate roles to review | Consequences to define with the reviewer |
| --- | --- | --- |
| Smart home | Camera, home hub, smart lock, environmental sensor | Privacy exposure, loss of household control, service interruption |
| Industrial IoT | Gateway, operator interface, controller, process sensor | Process downtime, integrity of readings or commands, possible safety effect only if the chosen scenario supports it |

For each profile used in a context, record its `profile_id`, a **proposed
role**, the network zone and access boundary, expected services, a concrete
consequence if unavailable or misused, and who reviewed those assumptions.
The current `iot-lab` bridge is one isolated network; it does not emulate a
separate industrial control zone or a real household network. Those boundaries
must be built and documented before claiming that a control is present.

The same profile may be used as a service-exposure example in both contexts,
but those two views are **not independent devices**. Keep a key such as
`(scenario_id, profile_id, capture_window_id)` and split evaluation by profile
or scenario. Do not duplicate rows across training and test sets. Keep the
reviewed scan 14 exposure labels separate from future combined-risk labels;
different context can change review priority, but it does not change what
Nmap observed.

Current review status: scenario roles and impact have **not** been assigned
or signed off. The dual-source lab capture establishes scripted normal HTTP
and controlled reconnaissance behaviour only. It does not prove compromise
or supply a low/medium/high device-risk label. Public flow and CVE datasets
cannot be joined to these Docker profiles without matched, applicable
evidence. See `COMBINED_RISK_LABELING_GUIDE.md` before training.

Next, select a small set of representative profiles for each context and
write down the assumed role and consequence. Then collect the relevant
traffic and review one device/window label at a time. Preserve `unknown`
when evidence is insufficient.
