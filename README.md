# Sentinel — Network IDS presentation prototype

A presentation-first prototype for explaining a network intrusion detection workflow: observe traffic, match signatures, review alerts, and walk through an auditable response. The interface is intentionally explanatory and interactive rather than a production security console.

## Run locally

```bash
npm install
npm run dev
```

For a production build:

```bash
npm run build
npm run preview
```

## Walkthrough

- **Overview** — guided IDS loop, sample traffic chart, event queue, and presenter cue.
- **Live traffic** — replay generated flow metadata, filter protocols, inspect sample flows, and explore a conceptual sensor topology.
- **Detections** — search and filter alerts, review rule context, and update an alert's local analyst status.
- **Detection rules** — inspect Suricata/Snort-style example signatures, enable or pause rules in the UI, add a demo rule, or export enabled examples as a `.rules` file.
- **Response** — select an alert, preview the playbook, and simulate containment, notification, and evidence logging.
- **Presenter guide** — section-by-section talk track, key points, and next/previous navigation.

## Important scope note

This is a **UI prototype with generated sample data only**. It does not capture or monitor live packets, run Suricata/Snort, load rules into an IDS engine, contact an API, block IPs, or modify network/endpoint controls. The rule text is illustrative and should be validated in the target IDS before real use. A production deployment still needs a packet source (such as a configured SPAN/TAP), an IDS engine, secure event transport/storage, alert tuning, and approved response integrations.
