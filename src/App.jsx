import { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowDownLeft,
  ArrowRight,
  ArrowUpRight,
  Bell,
  BookOpen,
  CalendarDays,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  CircleHelp,
  Clock3,
  Download,
  Eye,
  FilePlus2,
  Filter,
  Globe2,
  Laptop,
  Layers,
  LockKeyhole,
  Menu,
  MoreHorizontal,
  Network,
  Pause,
  Play,
  Plus,
  Radio,
  Radar,
  Search,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Terminal,
  Wifi,
  X,
  Zap,
} from 'lucide-react';

const NAV_ITEMS = [
  { id: 'overview', label: 'Overview', icon: Radar, note: 'A guided summary of network activity and the detection-to-response flow.' },
  { id: 'traffic', label: 'Live traffic', icon: Activity, note: 'Explore sample network flows at the sensor boundary.' },
  { id: 'detections', label: 'Detections', icon: ShieldAlert, note: 'Investigate the alerts created when a rule matches traffic.' },
  { id: 'rules', label: 'Detection rules', icon: Layers, note: 'See how IDS signatures describe suspicious patterns.' },
  { id: 'response', label: 'Response', icon: Zap, note: 'Walk through a safe, auditable response playbook.' },
];

const SEED_EVENTS = [
  {
    id: 'EVT-1042', title: 'SSH brute-force attempt', ruleName: 'SSH brute-force threshold', ruleId: '1001001',
    severity: 'High', src: '45.83.12.41', srcPort: '51842', dst: '10.0.4.12', dstPort: '22', protocol: 'SSH',
    time: '10:42:18', ago: '2 min ago', status: 'Open', confidence: 'High confidence',
    detail: 'Seven failed SSH handshakes from one external host reached the same protected server in under a minute.',
    explanation: 'The SSH threshold rule tracks failed connection attempts by source address. Once the configured count is crossed inside the time window, the IDS raises an alert for analyst review.',
    recommendation: 'Check whether the destination is expected to accept SSH from the internet. If not, contain the source and review authentication logs.',
    signature: 'alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (msg:"SSH brute-force threshold"; flow:to_server,established; detection_filter:track by_src, count 6, seconds 60; classtype:attempted-admin; sid:1001001; rev:1;)'
  },
  {
    id: 'EVT-1041', title: 'Unusual DNS beacon interval', ruleName: 'Suspicious DNS beacon', ruleId: '1001003',
    severity: 'Medium', src: '10.0.4.27', srcPort: '53110', dst: '194.26.22.18', dstPort: '53', protocol: 'DNS',
    time: '10:33:04', ago: '11 min ago', status: 'Investigating', confidence: 'Needs review',
    detail: 'A workstation made repeated DNS queries at a regular interval to a rarely seen external domain.',
    explanation: 'A periodic query pattern can be a sign of command-and-control beaconing. Timing is a useful clue, but DNS repetition alone is not proof of compromise.',
    recommendation: 'Check the queried name against approved domains and correlate the device with endpoint telemetry before escalating.',
    signature: 'alert dns $HOME_NET any -> any any (msg:"Suspicious DNS beacon candidate"; dns.query; content:"cdn-sync"; nocase; sid:1001003; rev:1;)'
  },
  {
    id: 'EVT-1039', title: 'Port sweep across admin subnet', ruleName: 'Vertical TCP port sweep', ruleId: '1001002',
    severity: 'High', src: '103.212.44.9', srcPort: '46301', dst: '10.0.1.0/24', dstPort: '1–1024', protocol: 'TCP',
    time: '10:16:52', ago: '28 min ago', status: 'Open', confidence: 'High confidence',
    detail: 'A single source contacted a large number of destination ports across the administrative subnet.',
    explanation: 'The scan rule groups repeated SYN probes by source. Reconnaissance may come before exploitation, so the IDS highlights the scope of the sweep.',
    recommendation: 'Confirm the source is not an authorized scanner. If unexpected, block at the edge and inspect the targeted hosts for follow-on attempts.',
    signature: 'alert tcp $EXTERNAL_NET any -> $HOME_NET 1:1024 (msg:"Vertical TCP port sweep"; flags:S; threshold:type both, track by_src, count 10, seconds 5; classtype:network-scan; sid:1001002; rev:1;)'
  },
  {
    id: 'EVT-1038', title: 'Unexpected outbound RDP connection', ruleName: 'Unusual outbound remote access', ruleId: '1001005',
    severity: 'Low', src: '10.0.3.18', srcPort: '54402', dst: '185.220.101.4', dstPort: '3389', protocol: 'RDP',
    time: '09:51:30', ago: '1 hr ago', status: 'Contained', confidence: 'Low confidence',
    detail: 'Several outbound connection attempts to an external remote-access service were denied by gateway policy.',
    explanation: 'The gateway already denied these RDP connection attempts. The alert provides visibility into repeated attempts; it does not mean a session was established.',
    recommendation: 'Review the application owner and destination reputation. Keep the existing egress policy in place while the activity is understood.',
    signature: 'alert tcp $HOME_NET any -> $EXTERNAL_NET 3389 (msg:"Unusual outbound remote access"; flow:to_server,established; classtype:policy-violation; sid:1001005; rev:1;)'
  },
  {
    id: 'EVT-1035', title: 'Cleartext login over HTTP', ruleName: 'Cleartext credential post', ruleId: '1001004',
    severity: 'Medium', src: '10.0.5.30', srcPort: '49211', dst: '10.0.2.80', dstPort: '80', protocol: 'HTTP',
    time: '09:27:09', ago: '2 hr ago', status: 'Open', confidence: 'Medium confidence',
    detail: 'An HTTP POST contained a form-encoded payload on an internal segment.',
    explanation: 'The rule spots a potentially unsafe transport pattern. A match does not reveal the password; it signals that the application should use encrypted transport.',
    recommendation: 'Identify the service owner and move the login flow to HTTPS. Treat any exposed credentials according to your response policy.',
    signature: 'alert http $HOME_NET any -> $HOME_NET any (msg:"Cleartext credential post"; flow:established,to_server; http.method; content:"POST"; http.header; content:"application/x-www-form-urlencoded"; nocase; sid:1001004; rev:1;)'
  },
  {
    id: 'EVT-1031', title: 'Unexpected SMB negotiation', ruleName: 'SMB from guest segment', ruleId: '1001006',
    severity: 'Low', src: '10.0.8.16', srcPort: '49802', dst: '10.0.1.21', dstPort: '445', protocol: 'SMB',
    time: '08:54:41', ago: '3 hr ago', status: 'Resolved', confidence: 'Low confidence',
    detail: 'A guest-network device attempted to negotiate an SMB session with an internal file server.',
    explanation: 'The network segmentation policy expects guest clients to stay isolated. This signature flags a connection attempt across that boundary.',
    recommendation: 'Verify VLAN and firewall policy. No session was established in this sample event.',
    signature: 'alert tcp $HOME_NET any -> $HOME_NET 445 (msg:"SMB from guest segment"; flow:to_server,established; sid:1001006; rev:1;)'
  },
];

const SEED_RULES = [
  {
    id: '1001001', name: 'SSH brute-force threshold', group: 'Access abuse', severity: 'High', enabled: true, hits: 12,
    description: 'Flags repeated SSH connection attempts from one source within a short window.',
    signature: 'alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (msg:"SSH brute-force threshold"; flow:to_server,established; detection_filter:track by_src, count 6, seconds 60; classtype:attempted-admin; sid:1001001; rev:1;)'
  },
  {
    id: '1001002', name: 'Vertical TCP port sweep', group: 'Reconnaissance', severity: 'High', enabled: true, hits: 8,
    description: 'Looks for a source probing many low-numbered ports in a brief interval.',
    signature: 'alert tcp $EXTERNAL_NET any -> $HOME_NET 1:1024 (msg:"Vertical TCP port sweep"; flags:S; threshold:type both, track by_src, count 10, seconds 5; classtype:network-scan; sid:1001002; rev:1;)'
  },
  {
    id: '1001003', name: 'Suspicious DNS beacon', group: 'Command & control', severity: 'Medium', enabled: true, hits: 6,
    description: 'Highlights a known sample query token that may indicate periodic check-ins.',
    signature: 'alert dns $HOME_NET any -> any any (msg:"Suspicious DNS beacon candidate"; dns.query; content:"cdn-sync"; nocase; sid:1001003; rev:1;)'
  },
  {
    id: '1001004', name: 'Cleartext credential post', group: 'Credential exposure', severity: 'Medium', enabled: true, hits: 3,
    description: 'Identifies a form-encoded HTTP POST that should be reviewed for cleartext login risk.',
    signature: 'alert http $HOME_NET any -> $HOME_NET any (msg:"Cleartext credential post"; flow:established,to_server; http.method; content:"POST"; http.header; content:"application/x-www-form-urlencoded"; nocase; sid:1001004; rev:1;)'
  },
  {
    id: '1001005', name: 'Unusual outbound remote access', group: 'Policy violation', severity: 'Low', enabled: false, hits: 1,
    description: 'Catches outbound remote-access traffic that is not normally expected from this zone.',
    signature: 'alert tcp $HOME_NET any -> $EXTERNAL_NET 3389 (msg:"Unusual outbound remote access"; flow:to_server,established; classtype:policy-violation; sid:1001005; rev:1;)'
  },
  {
    id: '1001006', name: 'SMB from guest segment', group: 'Segmentation', severity: 'Low', enabled: true, hits: 2,
    description: 'Flags an SMB connection attempt crossing the guest-to-internal network boundary.',
    signature: 'alert tcp 10.0.8.0/24 any -> 10.0.1.0/24 445 (msg:"SMB from guest segment"; flow:to_server,established; classtype:policy-violation; sid:1001006; rev:1;)'
  },
];

const SEED_PACKETS = [
  { id: 'PKT-0918', time: '10:42:18.092', protocol: 'SSH', src: '45.83.12.41:51842', dst: '10.0.4.12:22', summary: 'Repeated failed handshake', bytes: '74 B', result: 'Flagged', eventId: 'EVT-1042' },
  { id: 'PKT-0917', time: '10:41:50.441', protocol: 'HTTPS', src: '10.0.2.33:53100', dst: '151.101.1.69:443', summary: 'TLS application data', bytes: '1.4 KB', result: 'Allowed' },
  { id: 'PKT-0916', time: '10:40:27.180', protocol: 'DNS', src: '10.0.4.27:53110', dst: '194.26.22.18:53', summary: 'Repeated query: cdn-sync', bytes: '122 B', result: 'Flagged', eventId: 'EVT-1041' },
  { id: 'PKT-0915', time: '10:39:05.772', protocol: 'TCP', src: '103.212.44.9:46301', dst: '10.0.1.18:445', summary: 'SYN probe · admin segment', bytes: '60 B', result: 'Flagged', eventId: 'EVT-1039' },
  { id: 'PKT-0914', time: '10:37:51.205', protocol: 'HTTPS', src: '10.0.5.18:57001', dst: '142.250.72.14:443', summary: 'TLS application data', bytes: '892 B', result: 'Allowed' },
  { id: 'PKT-0913', time: '10:36:17.614', protocol: 'HTTP', src: '10.0.5.30:49211', dst: '10.0.2.80:80', summary: 'POST · form-encoded payload', bytes: '604 B', result: 'Flagged', eventId: 'EVT-1035' },
];

const SCENARIOS = [
  {
    id: 'ssh', title: 'SSH brute-force', category: 'Access abuse', icon: LockKeyhole, severity: 'High',
    description: 'A remote host makes repeated SSH attempts against a protected server.', ruleId: '1001001', ruleName: 'SSH brute-force threshold',
    src: '45.83.12.41', srcPort: '51842', dst: '10.0.4.12', dstPort: '22', protocol: 'SSH',
    detail: 'Seven failed SSH handshakes from one external host reached the same protected server in under a minute.',
    explanation: 'The SSH threshold rule tracks failed connection attempts by source address. Crossing the configured count inside the time window produces an alert for analyst review.',
    recommendation: 'Check whether the destination should accept SSH from the internet. If not, contain the source and review authentication logs.'
  },
  {
    id: 'scan', title: 'Port sweep', category: 'Reconnaissance', icon: Network, severity: 'High',
    description: 'One source probes many ports across a protected subnet.', ruleId: '1001002', ruleName: 'Vertical TCP port sweep',
    src: '103.212.44.9', srcPort: '46301', dst: '10.0.1.0/24', dstPort: '1–1024', protocol: 'TCP',
    detail: 'A single source sent SYN probes to multiple low-numbered ports across the administrative subnet.',
    explanation: 'The scan rule groups repeated SYN probes by source. Reconnaissance can precede exploitation, so the IDS highlights the breadth of the sweep.',
    recommendation: 'Confirm the source is not an authorized scanner. If unexpected, block at the edge and inspect targeted hosts for follow-on activity.'
  },
  {
    id: 'dns', title: 'DNS beacon pattern', category: 'Command & control', icon: Globe2, severity: 'Medium',
    description: 'A workstation repeatedly queries a rare domain at a regular interval.', ruleId: '1001003', ruleName: 'Suspicious DNS beacon',
    src: '10.0.4.27', srcPort: '53110', dst: '194.26.22.18', dstPort: '53', protocol: 'DNS',
    detail: 'A workstation made repeated DNS queries to a rare external name at an unusually regular interval.',
    explanation: 'Periodic DNS patterns can indicate command-and-control beaconing. Timing is a clue, not proof; the analyst should correlate with endpoint data.',
    recommendation: 'Check the queried name against approved domains and correlate the device with endpoint telemetry before escalating.'
  },
];

const INITIAL_RESPONSE_LOG = [
  { time: '10:42:18', title: 'Alert created', detail: 'SSH brute-force threshold matched · EVT-1042', type: 'alert' },
  { time: '10:39:51', title: 'Sensor heartbeat received', detail: 'CORE-GW-01 · packet metadata stream healthy', type: 'sensor' },
  { time: '10:33:04', title: 'Analyst review started', detail: 'DNS beacon candidate · EVT-1041', type: 'review' },
];

const GUIDE_COPY = {
  overview: {
    label: '01 · THE BIG PICTURE', title: 'Start with the detection loop',
    intro: 'A network IDS observes traffic at a boundary, compares it with detection logic, and gives an analyst evidence to act on.',
    say: 'Sentinel demonstrates the network intrusion detection workflow. It follows sample traffic, identifies patterns that match detection rules, and gives an analyst the evidence needed to decide what happens next.',
    points: ['The sensor is positioned where network traffic can be observed.', 'Rules turn recognizable patterns into alerts.', 'Response is a separate, deliberate step—not an automatic assumption.'],
  },
  traffic: {
    label: '02 · SEE THE SIGNAL', title: 'Explain what the sensor sees',
    intro: 'A sensor can inspect packet and flow metadata at a network tap or mirror port without being an endpoint agent.',
    say: 'The sensor view presents generated network flows with their source, destination, protocol, and outcome. A suspicious pattern is a signal to investigate, not automatic proof of an incident.',
    points: ['Traffic enters through a monitored network boundary.', 'The flow table shows source, destination, protocol, and a short summary.', 'This prototype replays examples; it does not capture live traffic.'],
  },
  detections: {
    label: '03 · UNDERSTAND AN ALERT', title: 'Show why a detection fired',
    intro: 'An alert should carry enough context for a person to validate the signal instead of treating every match as a confirmed breach.',
    say: 'Each detection connects a rule match to the affected endpoints, severity, and supporting context. Analyst review determines whether the signal represents a genuine security incident.',
    points: ['Severity helps prioritize; it is not a verdict.', 'The rule ID links an alert to its detection logic.', 'Investigating and resolving are explicit analyst decisions.'],
  },
  rules: {
    label: '04 · MAKE DETECTION EXPLAINABLE', title: 'Connect behavior to a rule',
    intro: 'Signatures describe observable patterns. In a real sensor, validated rules are loaded into a detection engine such as Suricata or Snort.',
    say: 'Detection rules describe observable network behavior through matching conditions and a unique signature identifier. These examples illustrate Suricata-style logic and only affect this demonstration.',
    points: ['A rule states what to match and what alert to raise.', 'Thresholds help reduce noisy one-off matches.', 'This UI does not load rules into a live IDS engine.'],
  },
  response: {
    label: '05 · CLOSE THE LOOP', title: 'Contain with a human in control',
    intro: 'A detection system can feed a response workflow. Keep response actions visible, auditable, and proportionate to confidence.',
    say: 'The response playbook connects an investigated alert to a controlled sequence of enrichment, containment planning, analyst notification, and evidence preservation. Every action here is simulated and recorded locally.',
    points: ['Triage the alert and check the evidence.', 'Choose a documented containment or notification step.', 'Record the outcome so another analyst can follow the decision.'],
  },
};

const IS_ACTIVE = (status) => !['Contained', 'Resolved', 'Closed'].includes(status);
const PAGE_DESCRIPTIONS = {
  overview: 'A guided view of how network traffic becomes a threat signal—and what happens next.',
  traffic: 'Follow sample flows from the edge sensor and see how suspicious patterns stand out.',
  detections: 'Review each alert, inspect the exact signal that fired, and decide what it means.',
  rules: 'Explore the signatures that turn observable network patterns into explainable alerts.',
  response: 'Connect an alert to a safe, auditable response. All actions on this page are simulated.',
};

function App() {
  const [activeTab, setActiveTab] = useState('overview');
  const [presenterOpen, setPresenterOpen] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [events, setEvents] = useState(SEED_EVENTS);
  const [rules, setRules] = useState(SEED_RULES);
  const [packets, setPackets] = useState(SEED_PACKETS);
  const [responseLogs, setResponseLogs] = useState(INITIAL_RESPONSE_LOG);
  const [packetTotal, setPacketTotal] = useState(128431);
  const [simulationCount, setSimulationCount] = useState(0);
  const [notifications, setNotifications] = useState([]);
  const [modal, setModal] = useState(null);
  const [selectedScenario, setSelectedScenario] = useState('ssh');
  const [selectedResponseId, setSelectedResponseId] = useState(null);
  const [autoContain, setAutoContain] = useState(false);
  const [streamRunning, setStreamRunning] = useState(true);
  const [chartRange, setChartRange] = useState('24H');
  const [trafficFilter, setTrafficFilter] = useState('All');
  const [eventSearch, setEventSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState('All');
  const [expandedRule, setExpandedRule] = useState(null);
  const [walkthroughOpen, setWalkthroughOpen] = useState(false);
  const [walkthroughIndex, setWalkthroughIndex] = useState(0);
  const [walkthroughEventId, setWalkthroughEventId] = useState(null);
  const [walkthroughActionNote, setWalkthroughActionNote] = useState('Ready to begin the guided incident walkthrough.');
  const [contextNote, setContextNote] = useState('Select a metric, alert, flow, rule, or response step to see why it matters.');

  const currentPage = NAV_ITEMS.find((item) => item.id === activeTab) || NAV_ITEMS[0];
  const walkthroughTabs = ['overview', 'traffic', 'rules', 'detections', 'response'];
  const guide = GUIDE_COPY[activeTab];
  const activeAlerts = events.filter((event) => IS_ACTIVE(event.status));
  const highAlerts = activeAlerts.filter((event) => event.severity === 'High');
  const enabledRules = rules.filter((rule) => rule.enabled).length;
  const selectedEvent = modal?.type === 'event' ? events.find((event) => event.id === modal.eventId) : null;
  const selectedPacket = modal?.type === 'packet' ? modal.packet : null;
  const responseEvent = events.find((event) => event.id === selectedResponseId)
    || events.find((event) => IS_ACTIVE(event.status))
    || events[0];
  const walkthroughIncident = events.find((event) => event.id === walkthroughEventId) || events[0];

  useEffect(() => {
    if (!walkthroughOpen) return;
    const targets = ['.metric-grid', '.packet-panel', '.rules-grid .rule-card', '.detection-list-panel', '.playbook-panel'];
    const target = document.querySelector(targets[walkthroughIndex]);
    if (target) target.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }, [walkthroughOpen, walkthroughIndex, activeTab, walkthroughEventId]);

  const visibleEvents = useMemo(() => events.filter((event) => {
    const term = eventSearch.trim().toLowerCase();
    const matchesSearch = !term || [event.title, event.ruleName, event.ruleId, event.src, event.dst, event.protocol, event.status]
      .some((value) => String(value).toLowerCase().includes(term));
    const matchesSeverity = severityFilter === 'All' || event.severity === severityFilter;
    return matchesSearch && matchesSeverity;
  }), [events, eventSearch, severityFilter]);

  const visiblePackets = useMemo(() => trafficFilter === 'All'
    ? packets
    : packets.filter((packet) => packet.protocol === trafficFilter), [packets, trafficFilter]);

  const addToast = (title, message, tone = 'info') => {
    const id = `${Date.now()}-${Math.random().toString(16).slice(2)}`;
    setNotifications((current) => [{ id, title, message, tone }, ...current].slice(0, 3));
  };

  const removeToast = (id) => setNotifications((current) => current.filter((item) => item.id !== id));

  const navigate = (id) => {
    const page = NAV_ITEMS.find((item) => item.id === id);
    if (!page) return;
    setActiveTab(id);
    setContextNote(page.note);
    setMobileNavOpen(false);
    addToast(id === activeTab ? `${page.label} already open` : `${page.label} opened`, id === activeTab ? `You are already viewing this section. ${page.note}` : page.note, 'info');
  };

  const openSimulation = (scenarioId = 'ssh') => {
    setSelectedScenario(scenarioId);
    setModal({ type: 'simulate' });
    addToast('Simulation lab ready', 'Choose a sample threat to see a rule match flow through the prototype.', 'info');
  };

  const simulateThreat = (scenarioOverride = selectedScenario, forceMatch = false, forceManualReview = false) => {
    const scenario = SCENARIOS.find((item) => item.id === scenarioOverride) || SCENARIOS[0];
    const idNumber = 1043 + simulationCount;
    const eventId = `EVT-${idNumber}`;
    const time = new Date().toLocaleTimeString('en-GB', { hour12: false });
    const matchedRule = rules.find((rule) => rule.id === scenario.ruleId);
    if (matchedRule && !matchedRule.enabled && !forceMatch) {
      const unalertedPacket = {
        id: `PKT-${String(919 + packets.length - SEED_PACKETS.length + simulationCount).padStart(4, '0')}`,
        time: `${time}.042`, protocol: scenario.protocol,
        src: `${scenario.src}:${scenario.srcPort}`, dst: `${scenario.dst}:${scenario.dstPort}`,
        summary: `${scenario.title} pattern · rule paused`, bytes: '74 B', result: 'No match',
      };
      setPackets((current) => [unalertedPacket, ...current]);
      setPacketTotal((current) => current + 468);
      setSimulationCount((current) => current + 1);
      setModal(null);
      addToast('No alert raised', `${scenario.ruleName} is paused, so the sample flow was observed but did not create an alert. Re-enable the rule to test a match.`, 'warning');
      return;
    }
    const automaticallyContained = !forceManualReview && autoContain && scenario.severity === 'High';
    const event = {
      id: eventId,
      title: scenario.id === 'dns' ? 'Unusual DNS beacon interval' : scenario.id === 'scan' ? 'Port sweep across protected subnet' : 'SSH brute-force attempt',
      ruleName: scenario.ruleName,
      ruleId: scenario.ruleId,
      severity: scenario.severity,
      src: scenario.src,
      srcPort: scenario.srcPort,
      dst: scenario.dst,
      dstPort: scenario.dstPort,
      protocol: scenario.protocol,
      time,
      ago: 'just now',
      status: automaticallyContained ? 'Contained' : 'Open',
      confidence: scenario.severity === 'High' ? 'High confidence' : 'Needs review',
      detail: scenario.detail,
      explanation: scenario.explanation,
      recommendation: scenario.recommendation,
      signature: rules.find((rule) => rule.id === scenario.ruleId)?.signature || 'No matching enabled rule in this demo.',
    };
    const packet = {
      id: `PKT-${String(919 + packets.length - SEED_PACKETS.length + simulationCount).padStart(4, '0')}`,
      time: `${time}.042`, protocol: scenario.protocol,
      src: `${scenario.src}:${scenario.srcPort}`, dst: `${scenario.dst}:${scenario.dstPort}`,
      summary: scenario.id === 'ssh' ? 'Repeated failed SSH handshake' : scenario.id === 'scan' ? 'SYN probes · port sweep pattern' : 'Repeated DNS query · beacon pattern',
      bytes: scenario.id === 'dns' ? '122 B' : '74 B', result: 'Flagged', eventId,
    };
    setEvents((current) => [event, ...current]);
    setPackets((current) => [packet, ...current]);
    setPacketTotal((current) => current + 468);
    setSimulationCount((current) => current + 1);
    setModal(null);
    if (automaticallyContained) {
      setResponseLogs((current) => [{ time, title: 'Auto-containment simulated', detail: `${event.src} added to the demo blocklist · ${eventId}`, type: 'response' }, ...current]);
    }
    addToast(
      `${scenario.title} detected`,
      `${scenario.ruleName} matched and created ${eventId}${automaticallyContained ? '; the demo auto-containment policy also ran.' : ' for analyst review.'} No real traffic was captured or blocked.`,
      'success',
    );
  };

  const replaySampleTraffic = () => {
    if (!streamRunning) {
      addToast('Replay is paused', 'Resume the sample stream before replaying another flow.', 'warning');
      return;
    }
    const samples = [
      { protocol: 'HTTPS', src: '10.0.2.33:53100', dst: '151.101.1.69:443', summary: 'TLS application data', bytes: '1.2 KB', result: 'Allowed' },
      { protocol: 'DNS', src: '10.0.4.27:53110', dst: '1.1.1.1:53', summary: 'Standard DNS lookup', bytes: '96 B', result: 'Allowed' },
      { protocol: 'TCP', src: '10.0.6.12:49220', dst: '10.0.2.80:443', summary: 'Internal service connection', bytes: '512 B', result: 'Allowed' },
    ];
    const sample = samples[Math.floor(Math.random() * samples.length)];
    const now = new Date().toLocaleTimeString('en-GB', { hour12: false });
    const packet = { ...sample, id: `PKT-${String(919 + packets.length - SEED_PACKETS.length + simulationCount).padStart(4, '0')}`, time: `${now}.318` };
    setPackets((current) => [packet, ...current]);
    setPacketTotal((current) => current + 96 + Math.floor(Math.random() * 1100));
    addToast('Sample flow replayed', `${packet.protocol} flow added to the local traffic table. This is generated demo data, not a live packet capture.`, 'success');
  };

  const toggleStream = () => {
    const next = !streamRunning;
    setStreamRunning(next);
    addToast(next ? 'Sample stream resumed' : 'Sample stream paused', next
      ? 'The traffic view is ready to replay demo flows again.'
      : 'The replay is frozen; no new sample flows will be added until you resume.', 'info');
  };

  const updateEventStatus = (eventId, status, message) => {
    const event = events.find((item) => item.id === eventId);
    if (!event) return;
    setEvents((current) => current.map((item) => item.id === eventId ? { ...item, status } : item));
    addToast(`Alert ${status.toLowerCase()}`, message || `${event.id} status changed to ${status}. This is an analyst action in the demo.`, 'success');
  };

  const toggleRule = (ruleId) => {
    const rule = rules.find((item) => item.id === ruleId);
    if (!rule) return;
    const nextEnabled = !rule.enabled;
    setRules((current) => current.map((item) => item.id === ruleId ? { ...item, enabled: nextEnabled } : item));
    setContextNote(`${rule.name} is now ${nextEnabled ? 'enabled' : 'paused'} in this local demonstration. This changes which sample simulations can raise an alert; it does not update a live IDS engine.`);
    addToast(`Rule ${nextEnabled ? 'enabled' : 'paused'}`, `${rule.name} is ${nextEnabled ? 'active in' : 'excluded from'} the local demo simulation. No IDS engine was changed.`, nextEnabled ? 'success' : 'warning');
  };

  const toggleRuleDetails = (ruleId) => {
    const opening = expandedRule !== ruleId;
    setExpandedRule(opening ? ruleId : null);
    const rule = rules.find((item) => item.id === ruleId);
    setContextNote(opening && rule ? `${rule.name}: ${rule.description} The signature below shows the conditions a real IDS engine would evaluate.` : 'Rule details are collapsed. Expand a signature to inspect its matching logic and SID.');
    addToast(opening ? 'Signature details expanded' : 'Signature details collapsed', opening
      ? 'The rule text below is an illustrative Suricata-compatible example.'
      : 'The signature panel has been tucked away.', 'info');
  };

  const saveNewRule = (formValues) => {
    const id = String(1001007 + rules.length - SEED_RULES.length);
    const safeName = formValues.name.trim().replaceAll('"', '\\"');
    const signature = `alert ${formValues.protocol} $HOME_NET any -> $EXTERNAL_NET any (msg:"${safeName}"; flow:to_server,established; sid:${id}; rev:1;)`;
    const rule = {
      id,
      name: formValues.name.trim(),
      group: formValues.group,
      severity: formValues.severity,
      enabled: true,
      hits: 0,
      description: formValues.description.trim() || 'A custom demonstration signature, ready for review.',
      signature,
    };
    setRules((current) => [rule, ...current]);
    setModal(null);
    setExpandedRule(id);
    addToast('Demo rule added', `${rule.name} is enabled in this prototype only. Validate signatures in a real IDS before deployment.`, 'success');
  };

  const exportRules = () => {
    const activeSignatures = rules.filter((rule) => rule.enabled).map((rule) => rule.signature).join('\n');
    const blob = new Blob([`# Sentinel demo export — examples only; review before production use.\n${activeSignatures}\n`], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = 'sentinel-demo.rules';
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    addToast('Sample rules exported', 'Downloaded the enabled example signatures as sentinel-demo.rules. The file is not installed on a sensor.', 'success');
  };

  const setIncidentSelection = (eventId) => {
    setSelectedResponseId(eventId);
    const event = events.find((item) => item.id === eventId);
    if (event) addToast('Incident selected', `${event.id} · ${event.title}. The playbook preview now uses this alert.`, 'info');
  };

  const runPlaybook = () => {
    if (!responseEvent) {
      addToast('No alert to respond to', 'Simulate a detection first to populate the response queue.', 'warning');
      return;
    }
    const time = new Date().toLocaleTimeString('en-GB', { hour12: false });
    const isInternalSource = responseEvent.src.startsWith('10.');
    const containmentAction = isInternalSource ? `${responseEvent.src} queued for simulated endpoint isolation` : `${responseEvent.src} added to simulated blocklist`;
    setEvents((current) => current.map((item) => item.id === responseEvent.id ? { ...item, status: 'Contained' } : item));
    setResponseLogs((current) => [
      { time, title: 'Demo playbook completed', detail: `${containmentAction} · ${responseEvent.id}`, type: 'response' },
      { time, title: 'Analyst notification queued', detail: `Incident summary prepared for ${responseEvent.id}`, type: 'review' },
      ...current,
    ]);
    addToast('Response playbook completed', `${containmentAction}; an analyst notification was queued and evidence recorded. No network control was changed.`, 'success');
  };

  const handleAutoContain = () => {
    const next = !autoContain;
    setAutoContain(next);
    addToast(next ? 'Auto-containment enabled for the demo' : 'Auto-containment disabled', next
      ? 'Future high-severity simulations will be marked contained and added to the demo response log.'
      : 'Future simulations will wait in the analyst queue. Existing alerts are unchanged.', next ? 'warning' : 'info');
  };

  const setChartWindow = (range) => {
    setChartRange(range);
    setContextNote(`The chart is now showing the ${range.toLowerCase()} sample window. Its values are illustrative replay data, not live packet telemetry.`);
    addToast(`${range} window selected`, `The traffic chart is now showing the ${range.toLowerCase()} sample window.`, 'info');
  };

  const openEvent = (eventId) => setModal({ type: 'event', eventId });

  const copySpeakerNote = async () => {
    try {
      if (!navigator.clipboard?.writeText) throw new Error('Clipboard permission is unavailable.');
      await navigator.clipboard.writeText(guide.say);
      addToast('Speaker note copied', 'The current talk track is on your clipboard and ready to paste into your presentation notes.', 'success');
    } catch {
      addToast('Speaker note ready', 'Clipboard access is unavailable here. You can select and copy the talk track from this guide.', 'warning');
    }
  };

  const goToResponse = (eventId) => {
    setSelectedResponseId(eventId);
    setModal(null);
    setActiveTab('response');
    setContextNote('The selected alert is loaded into the response playbook. Review the evidence and simulated actions before treating containment as complete.');
    addToast('Response playbook opened', 'The selected alert is ready for a simulated, analyst-approved response.', 'info');
  };

  const pageAction = () => {
    if (activeTab === 'overview') openSimulation();
    else if (activeTab === 'traffic') replaySampleTraffic();
    else if (activeTab === 'detections') {
      setEventSearch('');
      setSeverityFilter('All');
      addToast('Detection filters cleared', 'Showing the full alert queue so you can choose an event to inspect.', 'info');
    } else if (activeTab === 'rules') {
      setModal({ type: 'rule' });
      addToast('New rule draft', 'Add a short description and choose a severity for the demo signature.', 'info');
    } else if (activeTab === 'response') runPlaybook();
  };

  const pageActionLabel = {
    overview: 'Run threat simulation',
    traffic: 'Replay sample flow',
    detections: 'Reset filters',
    rules: 'Add a rule',
    response: 'Run demo playbook',
  }[activeTab];

  const startWalkthrough = () => {
    const eventId = `EVT-${1043 + simulationCount}`;
    const sshRule = rules.find((rule) => rule.id === '1001001');
    if (sshRule && !sshRule.enabled) {
      setRules((current) => current.map((rule) => rule.id === '1001001' ? { ...rule, enabled: true } : rule));
    }
    setWalkthroughEventId(eventId);
    setAutoContain(false);
    setWalkthroughIndex(0);
    setWalkthroughOpen(true);
    setPresenterOpen(true);
    setActiveTab('overview');
    setTrafficFilter('All');
    setSeverityFilter('All');
    setEventSearch('');
    setExpandedRule(null);
    setSelectedResponseId(eventId);
    setModal(null);
    setSelectedScenario('ssh');
    setWalkthroughActionNote('ACTION COMPLETED · A new SSH brute-force sample has been generated. The same incident will now be followed through each stage.');
    setContextNote('A fresh SSH brute-force sample is being generated. The walkthrough will carry this same incident through traffic inspection, rule matching, analyst review, and simulated response.');
    simulateThreat('ssh', true, true);
  };

  const setWalkthroughScene = (index) => {
    const nextIndex = Math.max(0, Math.min(4, index));
    const tab = walkthroughTabs[nextIndex];
    setWalkthroughIndex(nextIndex);
    setActiveTab(tab);
    setModal(null);
    if (nextIndex === 0) {
      setTrafficFilter('All');
      setSeverityFilter('All');
      setExpandedRule(null);
      setWalkthroughActionNote('ACTION · The overview is ready. The generated incident is the reference point for every scene that follows.');
      setContextNote('The overview summarizes the sample incident created for this guided run.');
    } else if (nextIndex === 1) {
      setTrafficFilter('SSH');
      setWalkthroughActionNote('ACTION COMPLETED · The traffic table is filtered to SSH and the walkthrough incident is highlighted. Read the source, destination, service port, and flagged outcome together.');
      setContextNote('The SSH filter is active. The matching flow is highlighted in the packet stream so its endpoints, protocol, timing, and detection outcome can be compared in context.');
    } else if (nextIndex === 2) {
      setExpandedRule('1001001');
      setWalkthroughActionNote('ACTION COMPLETED · Detection rule SID 1001001 is expanded. The signature and threshold are now visible beside the incident context.');
      setContextNote('The SSH brute-force signature is expanded. SID 1001001 is the rule linked to the sample alert.');
    } else if (nextIndex === 3) {
      setSeverityFilter('High');
      setEventSearch('');
      setEvents((current) => current.map((event) => event.id === walkthroughEventId ? { ...event, status: 'Investigating' } : event));
      setResponseLogs((current) => [{ time: new Date().toLocaleTimeString('en-GB', { hour12: false }), title: 'Analyst review started', detail: `Walkthrough incident ${walkthroughEventId} moved to Investigating`, type: 'review' }, ...current]);
      setWalkthroughActionNote('ACTION COMPLETED · The walkthrough alert has been moved to Investigating. This models an analyst accepting the alert for review; it does not declare the activity a confirmed compromise.');
      setContextNote('High-severity alerts are in view. The generated SSH detection is highlighted in the queue so its source, destination, matched rule, and analyst status can be reviewed in context.');
    } else {
      setSelectedResponseId(walkthroughEventId);
      setWalkthroughActionNote('ACTION COMPLETED · The simulated playbook has run. The incident status, analyst notification, containment record, and audit trail now show the outcome. No real network control was changed.');
      setContextNote('The same SSH incident is loaded into the response playbook. All containment and audit actions remain simulated.');
      runPlaybook();
    }
  };

  const onMetricClick = (destination, message, filter = 'All') => {
    setContextNote(message);
    addToast('Metric explained', message, 'info');
    if (destination === 'detections') {
      setEventSearch('');
      setSeverityFilter(filter);
    }
    setActiveTab(destination);
  };

  const renderPage = () => {
    if (activeTab === 'traffic') {
      return <TrafficPage
        packets={visiblePackets}
        walkthroughEventId={walkthroughOpen ? walkthroughEventId : null}
        total={packetTotal}
        range={chartRange}
        streamRunning={streamRunning}
        trafficFilter={trafficFilter}
        onFilter={(protocol) => {
          setTrafficFilter(protocol);
          setContextNote(protocol === 'All' ? 'The flow table is showing all sample protocols.' : `The flow table is filtered to ${protocol}. Compare source, destination, and flow summaries to understand the protocol activity.`);
          addToast(`${protocol} traffic selected`, protocol === 'All' ? 'The flow table is showing every sample protocol.' : `The flow table is filtered to ${protocol} sample flows. The protocol mix and totals update with the filter.`, 'info');
        }}
        onRangeChange={setChartWindow}
        onReplay={replaySampleTraffic}
        onToggleStream={toggleStream}
        onInspect={(packet) => setModal({ type: 'packet', packet })}
        onNodeInfo={(name, copy) => addToast(name, copy, 'info')}
        onProtocolInfo={() => addToast('Protocol mix explained', 'Protocol labels describe how a flow communicates. HTTPS metadata does not reveal encrypted page content.', 'info')}
      />;
    }
    if (activeTab === 'detections') {
      return <DetectionsPage
        events={visibleEvents}
        walkthroughEventId={walkthroughOpen ? walkthroughEventId : null}
        allEvents={events}
        search={eventSearch}
        onSearch={setEventSearch}
        severity={severityFilter}
        onSeverity={(level) => {
          setSeverityFilter(level);
          setContextNote(level === 'All' ? 'All severity levels are visible. Severity helps prioritize review; it does not confirm an intrusion.' : `Only ${level.toLowerCase()} severity alerts are visible. Severity is a prioritization signal, not proof that an attack succeeded.`);
          addToast(`${level} severity filter applied`, level === 'All' ? 'Showing alerts at every severity.' : `Showing only ${level.toLowerCase()} severity alerts; severity does not confirm an intrusion.`, 'info');
        }}
        onOpen={openEvent}
        onViewAll={() => {
          setEventSearch('');
          setSeverityFilter('All');
          addToast('Detection filters cleared', 'Showing the full alert queue so you can choose any event to inspect.', 'info');
        }}
      />;
    }
    if (activeTab === 'rules') {
      return <RulesPage
        rules={rules}
        enabledRules={enabledRules}
        expandedRule={expandedRule}
        onToggle={toggleRule}
        onExpand={toggleRuleDetails}
        onAdd={() => { setModal({ type: 'rule' }); addToast('New rule draft', 'Add a short description and choose a severity for the demo signature.', 'info'); }}
        onExport={exportRules}
        onSimulate={openSimulation}
      />;
    }
    if (activeTab === 'response') {
      return <ResponsePage
        events={events}
        responseEvent={responseEvent}
        logs={responseLogs}
        autoContain={autoContain}
        onAutoContain={handleAutoContain}
        onSelect={setIncidentSelection}
        onRun={runPlaybook}
        onOpen={openEvent}
      />;
    }
    return <OverviewPage
      events={events}
      activeAlerts={activeAlerts}
      highAlerts={highAlerts}
      rules={rules}
      enabledRules={enabledRules}
      packetTotal={packetTotal}
      range={chartRange}
      onRangeChange={setChartWindow}
      onNavigate={navigate}
      onOpenEvent={openEvent}
      onSimulate={() => openSimulation()}
      onOpenGuide={() => { setPresenterOpen(true); addToast('Presenter guide opened', 'Use the speaker notes to introduce each stage in plain language.', 'info'); }}
      onMetricClick={onMetricClick}
    />;
  };

  return (
    <div className="app-shell theme-dark">
      <Sidebar
        activeTab={activeTab}
        activeAlerts={activeAlerts.length}
        mobileOpen={mobileNavOpen}
        onNavigate={navigate}
        onClose={() => setMobileNavOpen(false)}
        onSensorClick={() => addToast('Sensor status: healthy', 'CORE-GW-01 is a simulated sensor. A production deployment needs a configured SPAN/TAP interface and IDS engine.', 'info')}
      />
      <div className="app-main">
        <header className="topbar">
          <div className="topbar-left">
            <button className="mobile-menu-button icon-button" aria-label="Open navigation" onClick={() => setMobileNavOpen(true)}><Menu size={18} /></button>
            <div className="breadcrumb"><span>SECURITY OPERATIONS</span><ChevronRight size={13} /><strong>{currentPage.label}</strong></div>
          </div>
          <div className="topbar-right">
            <div className="date-chip"><CalendarDays size={14} /><span>{new Date().toLocaleDateString('en-US', { weekday: 'short', month: 'short', day: 'numeric' }).toUpperCase()}</span></div>
            <button className="icon-button notification-button" aria-label="Open detections" onClick={() => navigate('detections')}>
              <Bell size={17} />
              {activeAlerts.length > 0 && <span className="notification-dot" />}
            </button>
            <button className={`guide-toggle ${walkthroughOpen ? 'is-active' : ''}`} onClick={startWalkthrough}>
              <BookOpen size={15} /><span>Start walkthrough</span>
            </button>
            <button className={`guide-toggle ${presenterOpen ? 'is-active' : ''}`} onClick={() => {
              const next = !presenterOpen;
              setPresenterOpen(next);
              addToast(next ? 'Presenter guide opened' : 'Presenter guide closed', next ? 'Speaker notes are now visible beside the dashboard.' : 'You can reopen the walkthrough notes at any time.', 'info');
            }}>
              <BookOpen size={15} /><span>Presenter guide</span>
            </button>
            <div className="avatar" title="Demo analyst">A</div>
          </div>
        </header>

        <main className={`page-shell ${walkthroughOpen ? `walkthrough-open walkthrough-step-${walkthroughIndex + 1}` : ''}`}>
          <div className="page-heading">
            <div>
              <div className="eyebrow"><span className="eyebrow-dot" /> NETWORK IDS <span className="eyebrow-separator">/</span> SIMULATION WORKSPACE</div>
              <h1>{activeTab === 'overview' ? 'Network overview' : currentPage.label}</h1>
              <p>{PAGE_DESCRIPTIONS[activeTab]}</p>
            </div>
            <div className="page-heading-actions">
              <span className="demo-pill"><span className="demo-pill-dot" /> DEMO MODE</span>
              <button className="button button-primary" onClick={pageAction}>
                {activeTab === 'overview' && <Zap size={15} />}
                {activeTab === 'traffic' && <Play size={15} />}
                {activeTab === 'detections' && <SlidersHorizontal size={15} />}
                {activeTab === 'rules' && <Plus size={16} />}
                {activeTab === 'response' && <ShieldCheck size={16} />}
                <span>{pageActionLabel}</span>
              </button>
            </div>
          </div>

          {activeTab === 'overview' && <PresentationFlow onClick={navigate} />}
          {renderPage()}
          <section className="context-explainer" id="context-explainer" aria-live="polite">
            <div className="context-explainer-heading">
              <span className="context-kicker">CONTEXTUAL EXPLANATION</span>
              <span className="context-section-name">{currentPage.label}</span>
            </div>
            <div className="context-explainer-grid">
              <div><strong>What you’re viewing</strong><p>{PAGE_DESCRIPTIONS[activeTab]}</p></div>
              <div><strong>What it does</strong><p>{activeTab === 'traffic' ? 'Presents sample network-flow metadata so you can inspect endpoints, protocols, and outcomes.' : activeTab === 'detections' ? 'Collects rule matches into an alert queue for investigation and status tracking.' : activeTab === 'rules' ? 'Shows example signatures and lets you enable, pause, draft, and export demo rules.' : activeTab === 'response' ? 'Connects an alert to a visible, auditable response sequence using simulated actions.' : 'Summarizes sample network activity and connects each stage of the IDS workflow.'}</p></div>
              <div><strong>How it works</strong><p>{activeTab === 'traffic' ? 'Generated flow records are replayed locally; no packets are captured.' : activeTab === 'detections' ? 'Each sample alert includes a rule ID, severity, source, destination, and analyst status.' : activeTab === 'rules' ? 'The UI evaluates enabled example rules during local threat simulations; it does not load them into an IDS engine.' : activeTab === 'response' ? 'Selecting an alert fills a playbook preview; running it updates only the demo state and audit log.' : 'Sample counters, flows, and alerts illustrate the observe → detect → investigate → respond loop.'}</p></div>
              <div><strong>Why it matters</strong><p>{activeTab === 'traffic' ? 'Traffic context helps distinguish routine connections from patterns worth investigating.' : activeTab === 'detections' ? 'Evidence and analyst review reduce the risk of treating every rule match as a confirmed breach.' : activeTab === 'rules' ? 'Readable rules make detection logic easier to validate, tune, and explain.' : activeTab === 'response' ? 'Human review and an audit trail keep response decisions proportionate and accountable.' : 'A clear workflow helps explain how an IDS supports security teams without overstating what an alert proves.'}</p></div>
            </div>
            <div className="context-presenter-line"><span>Presentation note</span><p>{guide.say}</p></div>
            <div className="context-latest-note"><strong>Latest interaction</strong><span>{contextNote}</span></div>
          </section>
          {walkthroughOpen && <section className="walkthrough-panel" aria-label="Guided walkthrough">
            <div className="walkthrough-topline"><div><span className="context-kicker">GUIDED WALKTHROUGH</span><h2>{['Understand the overview','Inspect sample traffic','Explore detection rules','Review an alert','Follow the response'][walkthroughIndex]}</h2></div><button className="walkthrough-close" onClick={() => setWalkthroughOpen(false)}>Exit walkthrough <X size={14} /></button></div>
            <div className="walkthrough-progress" role="progressbar" aria-valuemin="1" aria-valuemax="5" aria-valuenow={walkthroughIndex + 1}><span style={{ width: `${((walkthroughIndex + 1) / 5) * 100}%` }} /></div>
            <div className="walkthrough-step-copy"><span>STEP {String(walkthroughIndex + 1).padStart(2, '0')} OF 05 · ONE INCIDENT, END TO END</span><p>{['A fresh SSH brute-force sample has been created. The overview connects the traffic signal, matching rule, alert, and response workflow that will be followed in this presentation.','The traffic view is filtered to SSH. The matching flow is highlighted in the stream, with source, destination, protocol, and flagged outcome visible in the table.','The SSH brute-force rule is expanded automatically. Its threshold condition and SID 1001001 explain why repeated failed connection attempts create a detection.','The generated SSH alert is highlighted in the queue. Its severity, source and destination, matched rule, and explanation connect the traffic evidence to an analyst decision.','The same SSH incident is selected in the response queue. The playbook presents enrichment, containment planning, analyst notification, and evidence preservation; running it changes only local demo state.'][walkthroughIndex]}</p></div>
            <section className="walkthrough-deep-dive" aria-live="polite">
              <div className="walkthrough-deep-dive-head"><span>INCIDENT DEEP DIVE</span><strong>{walkthroughIncident?.id || 'SAMPLE INCIDENT'} · {walkthroughIncident?.severity || 'HIGH'} PRIORITY</strong></div>
              {walkthroughIndex === 0 && <><h3>One signal, five connected stages</h3><p>The same SSH activity is followed from the sensor boundary to a rule match, alert triage, and a controlled response plan. Each stage adds context; none independently proves that an account was compromised.</p><div className="walkthrough-evidence-grid"><div><small>SOURCE</small><strong>{walkthroughIncident?.src}</strong></div><div><small>DESTINATION</small><strong>{walkthroughIncident?.dst}:{walkthroughIncident?.dstPort}</strong></div><div><small>PROTOCOL</small><strong>{walkthroughIncident?.protocol}</strong></div><div><small>RULE ID</small><strong>SID {walkthroughIncident?.ruleId}</strong></div></div></>}
              {walkthroughIndex === 1 && <><h3>Traffic evidence · connection pattern</h3><p>{walkthroughIncident?.detail} The flow metadata establishes who communicated, which service was targeted, and why the sensor marked the sample for review.</p><div className="walkthrough-evidence-grid"><div><small>SOURCE ADDRESS</small><strong>{walkthroughIncident?.src}:{walkthroughIncident?.srcPort}</strong></div><div><small>DESTINATION</small><strong>{walkthroughIncident?.dst}:{walkthroughIncident?.dstPort}</strong></div><div><small>TRANSPORT</small><strong>{walkthroughIncident?.protocol} / TCP</strong></div><div><small>OBSERVED RESULT</small><strong>Flagged sample</strong></div></div><p className="walkthrough-caveat">Metadata is not packet payload. This prototype uses generated records and does not capture or transmit network traffic.</p></>}
              {walkthroughIndex === 2 && <><h3>Detection logic · why the rule matched</h3><p>{walkthroughIncident?.explanation}</p><div className="walkthrough-rule-logic"><span>SID 1001001</span><strong>Track failed SSH attempts by source</strong><code>{walkthroughIncident?.signature || 'alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (detection_filter:track by_src, count 6, seconds 60; sid:1001001;)'}</code><small>Interpretation: six or more matching attempts within sixty seconds trigger an alert in this illustrative rule. The signature is displayed for learning; it is not loaded into Suricata or Snort.</small></div></>}
              {walkthroughIndex === 3 && <><h3>Alert triage · evidence before conclusion</h3><p>{walkthroughIncident?.detail}</p><div className="walkthrough-evidence-grid"><div><small>SEVERITY</small><strong>{walkthroughIncident?.severity}</strong></div><div><small>CONFIDENCE</small><strong>{walkthroughIncident?.confidence}</strong></div><div><small>STATUS</small><strong>{walkthroughIncident?.status}</strong></div><div><small>MATCHED SIGNATURE</small><strong>SID {walkthroughIncident?.ruleId}</strong></div></div><div className="walkthrough-analyst-check"><strong>Analyst validation</strong><span>Confirm whether SSH should be internet-facing, correlate failed logins with authentication logs, verify the source against approved scanners, and check for successful sessions after the failures.</span></div></>}
              {walkthroughIndex === 4 && <><h3>Response plan · controlled and auditable</h3><p>{walkthroughIncident?.recommendation}</p><ol className="walkthrough-response-list"><li><strong>Enrich source</strong><span>Review reputation, prior activity, and asset context.</span></li><li><strong>Containment decision</strong><span>Assess a temporary edge block only after validating the source and business impact.</span></li><li><strong>Notify analyst</strong><span>Record the incident summary, severity, and decision owner.</span></li><li><strong>Preserve evidence</strong><span>Retain the alert, flow metadata, signature ID, and investigation notes.</span></li></ol><p className="walkthrough-caveat">The playbook can update local demonstration state only. No firewall, endpoint, or network control is connected.</p></>}
            </section>
            <div className="walkthrough-presenter-notes"><div className="walkthrough-notes-heading"><BookOpen size={14}/><span>ON-SCREEN PRESENTATION</span></div><h3>{GUIDE_COPY[walkthroughTabs[walkthroughIndex]].title}</h3><p>{GUIDE_COPY[walkthroughTabs[walkthroughIndex]].say}</p><ul>{GUIDE_COPY[walkthroughTabs[walkthroughIndex]].points.map((point) => <li key={point}>{point}</li>)}</ul></div>
            <div className="walkthrough-actions"><button className="button button-secondary" disabled={walkthroughIndex === 0} onClick={() => setWalkthroughScene(walkthroughIndex - 1)}>Previous</button><span>{walkthroughIndex + 1} / 5</span><button className="button button-primary" onClick={() => { if (walkthroughIndex === 4) { setWalkthroughOpen(false); setModal(null); addToast('Walkthrough completed','The SSH sample has been followed from observation through analyst review to the simulated response plan. Explore any section again at your own pace.','success'); } else { setWalkthroughScene(walkthroughIndex + 1); } }}>{walkthroughIndex === 4 ? 'Finish walkthrough' : 'Continue to next scene'} <ArrowRight size={14} /></button></div>
          </section>}
          <footer className="app-footer">
            <span><span className="footer-live-dot" /> Local prototype · sample data only</span>
            <button onClick={() => addToast('About this prototype', 'The interface demonstrates a network IDS workflow. Live packet capture, rule loading, and firewall actions are not connected.', 'info')}><CircleHelp size={13} /> What is simulated?</button>
          </footer>
        </main>
      </div>

      {presenterOpen && <PresenterDrawer
        activeTab={activeTab}
        guide={guide}
        walkthroughOpen={walkthroughOpen}
        walkthroughIndex={walkthroughIndex}
        actionNote={walkthroughActionNote}
        onClose={() => { setPresenterOpen(false); addToast('Presenter guide closed', 'The walkthrough notes are hidden; the dashboard remains unchanged.', 'info'); }}
        onNavigate={navigate}
        onCopy={copySpeakerNote}
      />}

      {modal?.type === 'simulate' && <SimulationModal
        selectedScenario={selectedScenario}
        rules={rules}
        onSelect={setSelectedScenario}
        onClose={() => setModal(null)}
        onRun={simulateThreat}
      />}
      {modal?.type === 'event' && selectedEvent && <EventModal
        event={selectedEvent}
        onClose={() => setModal(null)}
        onStatus={updateEventStatus}
        onRespond={goToResponse}
      />}
      {modal?.type === 'packet' && selectedPacket && <PacketModal packet={selectedPacket} onClose={() => setModal(null)} onEvent={openEvent} />}
      {modal?.type === 'rule' && <RuleModal onClose={() => setModal(null)} onSave={saveNewRule} />}

      <ToastStack items={notifications} onRemove={removeToast} />
      {mobileNavOpen && <button className="mobile-scrim" aria-label="Close navigation" onClick={() => setMobileNavOpen(false)} />}
    </div>
  );
}

function Sidebar({ activeTab, activeAlerts, mobileOpen, onNavigate, onClose, onSensorClick }) {
  return (
    <aside className={`sidebar ${mobileOpen ? 'sidebar-mobile-open' : ''}`}>
      <div className="brand-lockup">
        <div className="brand-mark"><Shield size={19} strokeWidth={2.1} /><span /></div>
        <div className="brand-name">sentinel<span>.</span><small>NETWORK DEFENSE</small></div>
        <button className="sidebar-close icon-button" aria-label="Close navigation" onClick={onClose}><X size={17} /></button>
      </div>

      <button className="workspace-select" onClick={() => onSensorClick()}>
        <div className="workspace-icon"><Network size={16} /></div>
        <div className="workspace-copy"><strong>Campus network</strong><span>DEMO WORKSPACE</span></div>
        <ChevronDown size={14} className="workspace-chevron" />
      </button>

      <nav className="side-nav" aria-label="Main navigation">
        <div className="nav-section-label">MONITOR</div>
        {NAV_ITEMS.slice(0, 2).map((item) => <NavButton key={item.id} item={item} active={activeTab === item.id} onClick={() => onNavigate(item.id)} />)}
        <div className="nav-section-label nav-section-spaced">INVESTIGATE</div>
        {NAV_ITEMS.slice(2).map((item) => <NavButton key={item.id} item={item} active={activeTab === item.id} count={item.id === 'detections' ? activeAlerts : undefined} onClick={() => onNavigate(item.id)} />)}
      </nav>

      <div className="sidebar-grow" />
      <div className="sensor-card">
        <div className="sensor-card-head"><span className="sensor-live"><span /> SENSOR ONLINE</span><MoreHorizontal size={17} /></div>
        <div className="sensor-name"><div className="sensor-icon"><Radio size={16} /></div><div><strong>CORE-GW-01</strong><span>Edge sensor · replay</span></div></div>
        <div className="sensor-meter"><span /></div>
        <div className="sensor-health"><span>HEALTH</span><strong>99.98%</strong></div>
        <button className="sensor-details-link" onClick={onSensorClick}>Sensor details <ArrowRight size={13} /></button>
      </div>
      <div className="sidebar-footnote"><span className="footnote-icon"><Sparkles size={14} /></span><span><strong>Demo environment</strong><small>No live network actions</small></span></div>
      <div className="sidebar-profile"><div className="profile-avatar">A</div><div className="profile-copy"><strong>Alex Morgan</strong><span>Security analyst</span></div><MoreHorizontal size={16} /></div>
    </aside>
  );
}

function NavButton({ item, active, count, onClick }) {
  const Icon = item.icon;
  return (
    <button className={`nav-button ${active ? 'nav-button-active' : ''}`} onClick={onClick} aria-current={active ? 'page' : undefined}>
      <Icon size={17} strokeWidth={1.8} />
      <span>{item.label}</span>
      {count > 0 && <span className="nav-count">{count}</span>}
      {active && <span className="nav-active-rail" />}
    </button>
  );
}

function PresentationFlow({ onClick }) {
  const steps = [
    { n: '01', title: 'Observe traffic', sub: 'The sensor sees flows', tab: 'traffic', icon: Wifi },
    { n: '02', title: 'Match a rule', sub: 'A pattern raises an alert', tab: 'rules', icon: Radar },
    { n: '03', title: 'Review & respond', sub: 'An analyst takes action', tab: 'detections', icon: ShieldCheck },
  ];
  return (
    <section className="presentation-flow" aria-label="Network IDS workflow">
      <div className="flow-label"><span className="flow-label-icon"><BookOpen size={14} /></span><span>THE IDS LOOP</span></div>
      <div className="flow-steps">
        {steps.map((step, index) => {
          const Icon = step.icon;
          return <div className="flow-step-wrap" key={step.n}>
            <button className="flow-step" onClick={() => onClick(step.tab)}>
              <div className={`flow-step-icon flow-step-${index + 1}`}><Icon size={17} /></div>
              <div className="flow-step-copy"><span>{step.n} · {step.title}</span><small>{step.sub}</small></div>
              <ArrowRight className="flow-step-arrow" size={15} />
            </button>
            {index < steps.length - 1 && <div className="flow-connector" />}
          </div>;
        })}
      </div>
      <div className="flow-prototype-tag"><span className="mini-spark">✦</span> Click a stage to explore</div>
    </section>
  );
}

function OverviewPage({ events, activeAlerts, highAlerts, rules, enabledRules, packetTotal, range, onRangeChange, onNavigate, onOpenEvent, onSimulate, onOpenGuide, onMetricClick }) {
  const metrics = [
    { label: 'Packets inspected', value: packetTotal.toLocaleString(), detail: 'Sample window · all protocols', icon: Network, color: 'blue', change: '+12.8%', destination: 'traffic', why: 'Packet totals are generated sample counters. Open Live traffic to inspect the example flows.' },
    { label: 'Alerts in queue', value: String(activeAlerts.length).padStart(2, '0'), detail: `${events.length} total detections`, icon: ShieldAlert, color: 'orange', change: 'View queue', destination: 'detections', filter: 'All', why: `${activeAlerts.length} alerts are still open or under investigation. Contained and resolved items remain in the history.` },
    { label: 'High severity', value: String(highAlerts.length).padStart(2, '0'), detail: 'Priority for analyst review', icon: AlertTriangle, color: 'red', change: 'Needs review', destination: 'detections', filter: 'High', why: 'Severity helps prioritize an alert. It is not proof of a successful intrusion.' }, 
    { label: 'Rules enabled', value: `${enabledRules}/${rules.length}`, detail: 'Suricata-style examples', icon: Layers, color: 'teal', change: 'Manage rules', destination: 'rules', why: 'These signatures illustrate IDS logic. The prototype does not load them into Suricata or Snort.' },
  ];
  return (
    <>
      <div className="metric-grid">
        {metrics.map((metric) => <MetricCard key={metric.label} metric={metric} onClick={() => onMetricClick(metric.destination, metric.why, metric.filter)} />)}
      </div>

      <div className="dashboard-grid dashboard-grid-top">
        <TrafficChartCard range={range} onRangeChange={onRangeChange} packetTotal={packetTotal} />
        <DetectionPipeline onClick={onNavigate} />
      </div>

      <div className="dashboard-grid dashboard-grid-bottom">
        <RecentDetections events={events.slice(0, 5)} onOpen={onOpenEvent} onViewAll={() => onNavigate('detections')} />
        <div className="overview-side-column">
          <div className="speaker-card">
            <div className="speaker-card-icon"><BookOpen size={17} /></div>
            <div className="speaker-card-content">
              <div className="card-overline">PRESENTER CUE <span>01 / 05</span></div>
              <p>“An IDS observes network traffic and flags patterns. The analyst—not the alert—decides what happens next.”</p>
              <button onClick={onOpenGuide}>Open speaker notes <ArrowRight size={13} /></button>
            </div>
          </div>
          <ResponseActivity events={events} onNavigate={onNavigate} onSimulate={onSimulate} />
        </div>
      </div>
      <div className="data-note"><Sparkles size={14} /><span><strong>Simulation workspace.</strong> The traffic, counters, sensor health, and rule matches shown here are generated examples for demonstration.</span><button onClick={() => onNavigate('rules')}>Explore sample rules <ArrowRight size={13} /></button></div>
    </>
  );
}

function MetricCard({ metric, onClick }) {
  const Icon = metric.icon;
  return (
    <button className="metric-card" onClick={onClick}>
      <div className="metric-card-top"><span className={`metric-icon metric-${metric.color}`}><Icon size={17} /></span><span className={`metric-change ${metric.color === 'red' ? 'metric-change-alert' : ''}`}>{metric.change}</span></div>
      <span className="metric-value">{metric.value}</span>
      <span className="metric-label">{metric.label}</span>
      <span className="metric-detail">{metric.detail}</span>
    </button>
  );
}

function TrafficChartCard({ range, onRangeChange, packetTotal, compact = false }) {
  const series = {
    '1H': [24, 27, 31, 26, 40, 34, 52, 46, 62, 54, 69, 63, 78, 70, 91],
    '6H': [35, 42, 36, 50, 48, 60, 46, 67, 57, 77, 63, 83, 72, 88, 96],
    '24H': [30, 38, 34, 48, 40, 62, 52, 70, 61, 84, 72, 77, 90, 79, 96],
  }[range] || [30, 38, 34, 48, 40, 62, 52, 70, 61, 84, 72, 77, 90, 79, 96];
  const flagged = [11, 12, 10, 14, 13, 17, 16, 14, 19, 21, 17, 25, 22, 26, 30];
  const xAt = (index) => 16 + index * 47;
  const yAt = (value) => 188 - value * 1.58;
  const linePath = (values) => values.map((value, index) => `${index === 0 ? 'M' : 'L'} ${xAt(index)} ${yAt(value)}`).join(' ');
  const areaPath = `${linePath(series)} L ${xAt(series.length - 1)} 196 L ${xAt(0)} 196 Z`;
  const labels = range === '1H' ? ['-60m', '-45m', '-30m', '-15m', 'Now'] : range === '6H' ? ['06:00', '07:30', '09:00', '10:30', 'Now'] : ['00:00', '06:00', '12:00', '18:00', 'Now'];
  return (
    <section className={`panel chart-panel ${compact ? 'chart-panel-compact' : ''}`}>
      <div className="panel-heading chart-heading">
        <div><div className="panel-overline"><span className="live-dot" /> PACKET FLOW</div><h2>Traffic activity</h2><p>Sample packets inspected across the sensor boundary</p></div>
        <div className="chart-window" role="group" aria-label="Traffic chart time window">
          {['1H', '6H', '24H'].map((item) => <button key={item} className={range === item ? 'selected' : ''} aria-pressed={range === item} onClick={() => onRangeChange(item)}>{item}</button>)}
        </div>
      </div>
      <div className="chart-summary"><strong>{packetTotal.toLocaleString()}</strong><span>packets in sample</span><span className="chart-summary-divider" /><span className="chart-trend"><ArrowUpRight size={13} /> 12.8%</span><span className="chart-summary-muted">vs previous window</span></div>
      <div className="traffic-chart-wrap">
        <div className="chart-y-labels"><span>1.2k</span><span>900</span><span>600</span><span>300</span><span>0</span></div>
        <svg className="traffic-chart" viewBox="0 0 700 205" preserveAspectRatio="none" role="img" aria-label={`Sample packet volume over the last ${range}`}>
          <defs><linearGradient id="trafficFill" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stopColor="#4f79f6" stopOpacity=".18" /><stop offset="100%" stopColor="#4f79f6" stopOpacity="0" /></linearGradient></defs>
          {[38, 75, 112, 149, 186].map((y) => <line key={y} x1="16" y1={y} x2="674" y2={y} className="chart-grid-line" />)}
          <path d={areaPath} fill="url(#trafficFill)" />
          <path d={linePath(series)} fill="none" stroke="#5379f5" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" />
          <path d={linePath(flagged)} fill="none" stroke="#f5a35f" strokeWidth="1.8" strokeDasharray="4 5" strokeLinecap="round" />
          <circle cx={xAt(series.length - 1)} cy={yAt(series[series.length - 1])} r="4" fill="#fff" stroke="#5379f5" strokeWidth="2.5" />
        </svg>
      </div>
      <div className="chart-x-labels">{labels.map((label) => <span key={label}>{label}</span>)}</div>
      <div className="chart-legend"><span><i className="legend-dot legend-packets" />Packets inspected</span><span><i className="legend-dot legend-alerts" />Flagged activity</span><span className="chart-legend-note">Illustrative trend · not a live feed</span></div>
    </section>
  );
}

function DetectionPipeline({ onClick }) {
  const steps = [
    { n: '01', title: 'Ingest traffic', desc: 'A tap or SPAN port mirrors packets to the sensor.', icon: Wifi, tab: 'traffic', state: 'source' },
    { n: '02', title: 'Inspect patterns', desc: 'Signatures compare flows with known behaviors.', icon: Radar, tab: 'rules', state: 'match' },
    { n: '03', title: 'Raise an alert', desc: 'A match carries evidence and a priority level.', icon: AlertTriangle, tab: 'detections', state: 'alert' },
    { n: '04', title: 'Respond deliberately', desc: 'An analyst reviews a playbook before action.', icon: ShieldCheck, tab: 'response', state: 'respond' },
  ];
  return (
    <section className="panel pipeline-panel">
      <div className="panel-heading"><div><div className="panel-overline">HOW AN IDS WORKS</div><h2>From packet to response</h2><p>Four steps make detection explainable</p></div><span className="pipeline-badge">GUIDED</span></div>
      <div className="pipeline-list">
        {steps.map((step, index) => {
          const Icon = step.icon;
          return <button key={step.n} className="pipeline-item" onClick={() => onClick(step.tab)}>
            <div className={`pipeline-icon pipeline-icon-${step.state}`}><Icon size={16} /></div>
            <div className="pipeline-copy"><div><span className="pipeline-number">{step.n}</span><strong>{step.title}</strong></div><p>{step.desc}</p></div>
            <ChevronRight size={15} className="pipeline-chevron" />
            {index < steps.length - 1 && <span className="pipeline-stem" />}
          </button>;
        })}
      </div>
      <div className="pipeline-footer"><span><span className="pipeline-footer-dot" /> Conceptual workflow</span><button onClick={() => onClick('response')}>See response <ArrowRight size={12} /></button></div>
    </section>
  );
}

function RecentDetections({ events, onOpen, onViewAll }) {
  return (
    <section className="panel recent-panel">
      <div className="panel-heading recent-heading"><div><div className="panel-overline">LATEST SIGNALS</div><h2>Recent detections</h2><p>Open an alert to see the evidence and next step</p></div><button className="text-button" onClick={onViewAll}>View all alerts <ArrowRight size={13} /></button></div>
      {events.length === 0 ? <EmptyState title="No detections yet" body="Run a threat simulation to create a sample alert." /> : <div className="recent-list">
        {events.map((event) => <button className="recent-row" key={event.id} onClick={() => onOpen(event.id)}>
          <SeverityMark severity={event.severity} />
          <div className="recent-main"><strong>{event.title}</strong><span><span className="mono">{event.src}</span><ArrowRight size={11} /><span className="mono">{event.dst}</span></span></div>
          <span className={`severity-pill severity-${event.severity.toLowerCase()}`}>{event.severity}</span>
          <span className="recent-time">{event.ago}</span>
          <ChevronRight size={14} className="recent-chevron" />
        </button>)}
      </div>}
      <div className="table-footnote"><span className="table-footnote-dot" /> Alerts are signals to investigate—not confirmed breaches.</div>
    </section>
  );
}

function ResponseActivity({ events, onNavigate, onSimulate }) {
  const newest = events[0];
  return (
    <section className="panel response-activity-panel">
      <div className="panel-heading compact-panel-heading"><div><div className="panel-overline">RESPONSE STATUS</div><h2>Analyst workflow</h2></div><button className="more-button" aria-label="Explain response workflow" onClick={() => onNavigate('response')}><MoreHorizontal size={17} /></button></div>
      <div className="response-mini-status"><div className="response-mini-icon"><ShieldCheck size={17} /></div><div><strong>{newest?.status === 'Contained' ? 'Latest alert contained' : 'Human review in control'}</strong><span>{newest ? `${newest.id} · ${newest.status}` : 'Waiting for first alert'}</span></div></div>
      <div className="response-mini-steps"><span className="mini-step-done"><Check size={12} /> Detect</span><span className="mini-step-arrow" /><span className="mini-step-current"><Eye size={12} /> Review</span><span className="mini-step-arrow" /><span className="mini-step-wait"><Zap size={12} /> Respond</span></div>
      <p className="response-activity-copy">A rule can raise an alert; a person validates it before any simulated response runs.</p>
      <div className="response-panel-actions"><button className="button button-secondary button-small" onClick={() => onNavigate('response')}>View playbook <ArrowRight size={13} /></button><button className="subtle-icon-button" aria-label="Simulate an event" onClick={onSimulate}><Plus size={16} /></button></div>
    </section>
  );
}

function TrafficPage({ packets, walkthroughEventId, total, range, streamRunning, trafficFilter, onFilter, onRangeChange, onReplay, onToggleStream, onInspect, onNodeInfo, onProtocolInfo }) {
  const flagged = packets.filter((packet) => packet.result === 'Flagged').length;
  return (
    <div className="page-content traffic-page">
      <div className="traffic-status-strip">
        <div className="traffic-state"><span className={`traffic-state-indicator ${streamRunning ? 'is-running' : ''}`}><Radio size={15} /></span><div><strong>{streamRunning ? 'Sample stream replaying' : 'Sample stream paused'}</strong><span>CORE-GW-01 · generated flow metadata</span></div></div>
        <div className="traffic-status-stats"><div><span>PACKETS IN WINDOW</span><strong>{total.toLocaleString()}</strong></div><div><span>FLAGGED SAMPLES</span><strong className="text-orange">{flagged}</strong></div><div><span>MONITORED INTERFACE</span><strong>edge0 / mirror</strong></div></div>
        <button className="button button-secondary button-small" onClick={onToggleStream}>{streamRunning ? <Pause size={14} /> : <Play size={14} />}{streamRunning ? 'Pause replay' : 'Resume replay'}</button>
      </div>

      <div className="traffic-layout">
        <TrafficChartCard range={range} onRangeChange={onRangeChange} packetTotal={total} compact />
        <ProtocolCard packets={packets} onExplain={onProtocolInfo} />
      </div>

      <NetworkPath onNodeInfo={onNodeInfo} />

      <section className="panel packet-panel">
        <div className="panel-heading packet-heading"><div><div className="panel-overline">FLOW INSPECTOR</div><h2>Sample packet stream</h2><p>Click a flow to see what an analyst can inspect</p></div><div className="packet-controls">
          <div className="protocol-filter" role="group" aria-label="Filter packet protocol">{['All', 'SSH', 'TCP', 'DNS', 'HTTPS', 'HTTP'].map((protocol) => <button key={protocol} className={trafficFilter === protocol ? 'active' : ''} onClick={() => onFilter(protocol)}>{protocol}</button>)}</div>
          <button className="button button-primary button-small" onClick={onReplay} disabled={!streamRunning}><Play size={13} /> Replay one flow</button>
        </div></div>
        <div className="packet-table-wrap"><div className="packet-table packet-table-head"><span>TIME</span><span>PROTOCOL</span><span>SOURCE</span><span>DESTINATION</span><span>FLOW SUMMARY</span><span>RESULT</span><span /></div>
          {packets.length === 0 ? <EmptyState title="No flows match this protocol" body="Choose another protocol filter to see the sample traffic." /> : <div className="packet-table-body">
            {packets.map((packet) => <button key={packet.id} className={`packet-table packet-row ${packet.eventId === walkthroughEventId ? 'walkthrough-evidence-row' : ''}`} onClick={() => onInspect(packet)}>
              <span className="packet-time mono">{packet.time}</span><span><ProtocolBadge protocol={packet.protocol} /></span><span className="mono packet-endpoint">{packet.src}</span><span className="mono packet-endpoint">{packet.dst}</span><span className="packet-summary">{packet.summary}</span><span className={`packet-result ${packet.result === 'Flagged' ? 'result-flagged' : ''}`}><i />{packet.result}</span><ChevronRight size={14} className="packet-row-chevron" />
            </button>)}
          </div>}
        </div>
        <div className="packet-footnote"><span>Showing {packets.length} {trafficFilter === 'All' ? 'sample flows' : `${trafficFilter} flows`}</span><span>Packet contents are summarized; payloads are not captured.</span></div>
      </section>
      <div className="disclaimer-line"><Shield size={14} /><span><strong>Presentation note:</strong> real monitoring requires a packet source (SPAN/TAP), an IDS engine, and a secured event pipeline. This screen is a local simulation.</span></div>
    </div>
  );
}

function ProtocolCard({ packets, onExplain }) {
  const counts = ['HTTPS', 'TCP', 'DNS', 'HTTP'].map((protocol) => ({ protocol, count: packets.filter((packet) => packet.protocol === protocol).length }));
  const total = Math.max(1, counts.reduce((sum, item) => sum + item.count, 0));
  const colors = { HTTPS: '#5379f5', TCP: '#17b6a4', DNS: '#f6a35c', HTTP: '#bd7af2' };
  let current = 0;
  const stops = counts.map((item) => {
    const start = current;
    current += item.count / total * 100;
    return `${colors[item.protocol]} ${start}% ${current}%`;
  }).join(', ');
  return (
    <section className="panel protocol-panel">
      <div className="panel-heading"><div><div className="panel-overline">PROTOCOL MIX</div><h2>What is on the wire?</h2><p>Sample flows by protocol</p></div><button className="icon-button soft-icon-button" aria-label="Explain protocol mix" title="Explain protocol mix" onClick={onExplain}><CircleHelp size={15} /></button></div>
      <div className="protocol-content"><div className="donut-chart" style={{ background: `conic-gradient(${stops})` }}><div className="donut-center"><strong>{packets.length}</strong><span>flows</span></div></div><div className="protocol-legend">{counts.map((item) => <div key={item.protocol}><i style={{ background: colors[item.protocol] }} /><span>{item.protocol}</span><strong>{item.count}</strong></div>)}</div></div>
      <div className="protocol-explainer"><span className="info-mini">i</span><p>Protocol clues help focus an investigation; encrypted HTTPS content is not readable from metadata alone.</p></div>
    </section>
  );
}

function NetworkPath({ onNodeInfo }) {
  return (
    <section className="panel network-path-panel">
      <div className="panel-heading network-path-heading"><div><div className="panel-overline">SENSOR PLACEMENT</div><h2>Where the IDS looks</h2><p>A network sensor receives a copy of traffic at a trust boundary</p></div><span className="placement-chip"><span /> EXAMPLE TOPOLOGY</span></div>
      <div className="network-path">
        <button className="network-node" onClick={() => onNodeInfo('Untrusted internet', 'In a real deployment, edge policy controls what is allowed across this boundary. The diagram is conceptual.') }><div className="network-node-icon node-internet"><Globe2 size={20} /></div><strong>Internet</strong><span>Untrusted zone</span></button>
        <div className="network-link"><span className="network-link-line"><i /><i /><i /></span><span className="network-link-label">mirrored traffic</span></div>
        <button className="network-node network-node-sensor" onClick={() => onNodeInfo('CORE-GW-01 sensor', 'The IDS inspects mirrored traffic and emits alerts. This prototype does not attach to a real interface.') }><div className="sensor-orbit"><span /><div className="network-node-icon node-sensor"><Radar size={20} /></div></div><strong>IDS sensor</strong><span>CORE-GW-01 · demo</span><em><span /> INSPECTING</em></button>
        <div className="network-link"><span className="network-link-line"><i /><i /><i /></span><span className="network-link-label">policy-controlled</span></div>
        <button className="network-node" onClick={() => onNodeInfo('Protected network', 'The home network contains the servers and user endpoints the sensor is configured to protect.') }><div className="network-node-icon node-internal"><Server size={20} /></div><strong>Protected network</strong><span>10.0.0.0/16 · sample</span></button>
      </div>
    </section>
  );
}

function DetectionsPage({ events, walkthroughEventId, allEvents, search, onSearch, severity, onSeverity, onOpen, onViewAll }) {
  const activeCount = allEvents.filter((event) => IS_ACTIVE(event.status)).length;
  const highCount = allEvents.filter((event) => event.severity === 'High').length;
  const containedCount = allEvents.filter((event) => ['Contained', 'Resolved'].includes(event.status)).length;
  return (
    <div className="page-content detections-page">
      <div className="detection-summary-grid">
        <div className="summary-stat"><span className="summary-stat-icon summary-purple"><ShieldAlert size={16} /></span><span className="summary-stat-label">TOTAL DETECTIONS</span><strong>{String(allEvents.length).padStart(2, '0')}</strong><small>Generated sample events</small></div>
        <div className="summary-stat"><span className="summary-stat-icon summary-orange"><Clock3 size={16} /></span><span className="summary-stat-label">NEEDS REVIEW</span><strong>{String(activeCount).padStart(2, '0')}</strong><small>Open or investigating</small></div>
        <div className="summary-stat"><span className="summary-stat-icon summary-red"><AlertTriangle size={16} /></span><span className="summary-stat-label">HIGH SEVERITY</span><strong>{String(highCount).padStart(2, '0')}</strong><small>Prioritize, then validate</small></div>
        <div className="summary-stat"><span className="summary-stat-icon summary-green"><CheckCircle2 size={16} /></span><span className="summary-stat-label">CONTAINED / RESOLVED</span><strong>{String(containedCount).padStart(2, '0')}</strong><small>Analyst workflow state</small></div>
      </div>

      <div className="detections-layout">
        <section className="panel detection-list-panel">
          <div className="panel-heading detection-list-heading"><div><div className="panel-overline">ALERT QUEUE</div><h2>Detections to review</h2><p>Choose an alert to open its evidence and recommendation</p></div><button className="text-button" onClick={onViewAll}><Filter size={13} /> Clear filters</button></div>
          <div className="detection-toolbar">
            <label className="search-field"><Search size={15} /><input value={search} onChange={(event) => onSearch(event.target.value)} placeholder="Search rule, IP, or protocol" aria-label="Search detections" />{search && <button aria-label="Clear search" onClick={() => onSearch('')}><X size={13} /></button>}</label>
            <div className="severity-filters" role="group" aria-label="Filter by severity">{['All', 'High', 'Medium', 'Low'].map((item) => <button key={item} className={severity === item ? `filter-${item.toLowerCase()} active` : `filter-${item.toLowerCase()}`} onClick={() => onSeverity(item)}>{item}<span>{item === 'All' ? allEvents.length : allEvents.filter((event) => event.severity === item).length}</span></button>)}</div>
          </div>
          <div className="detection-list-head"><span>DETECTION / RULE</span><span>SOURCE → DESTINATION</span><span>SEVERITY</span><span>STATUS</span><span>LAST SEEN</span><span /></div>
          <div className="detection-list-body">
            {events.length === 0 ? <EmptyState title="No alerts match" body="Try another search term or clear the severity filter." /> : events.map((event) => <DetectionRow key={event.id} event={event} highlight={event.id === walkthroughEventId} onClick={() => onOpen(event.id)} />)}
          </div>
          <div className="detection-list-footer"><span>Showing <strong>{events.length}</strong> of {allEvents.length} detections</span><span className="detection-footer-note"><span /> Sample dataset · click a row for detail</span></div>
        </section>

        <aside className="detection-side-column">
          <section className="panel alert-anatomy-panel">
            <div className="panel-overline">ALERT ANATOMY</div><h2>What makes a useful alert?</h2><p>A clear signal helps the analyst verify context quickly.</p>
            <div className="anatomy-list">
              <div><span className="anatomy-number">01</span><span className="anatomy-icon anatomy-match"><Radar size={15} /></span><div><strong>Matched rule</strong><small>Which pattern fired?</small></div></div>
              <div><span className="anatomy-number">02</span><span className="anatomy-icon anatomy-context"><Network size={15} /></span><div><strong>Flow context</strong><small>Who talked to whom?</small></div></div>
              <div><span className="anatomy-number">03</span><span className="anatomy-icon anatomy-decision"><Eye size={15} /></span><div><strong>Human decision</strong><small>Signal or real incident?</small></div></div>
            </div>
            <div className="anatomy-note"><AlertTriangle size={15} /><span>Severity is a prioritization hint—not a verdict.</span></div>
          </section>
          <section className="panel confidence-panel"><div className="confidence-heading"><div className="confidence-shield"><ShieldCheck size={17} /></div><div><strong>Trust, but verify</strong><span>Analyst-first workflow</span></div></div><p>Review the rule, confirm the asset owner, and correlate with other telemetry before taking action.</p><button className="text-button" onClick={() => onOpen(allEvents[0]?.id)}>Inspect an example <ArrowRight size={13} /></button></section>
        </aside>
      </div>
      <div className="disclaimer-line"><Shield size={14} /><span>Every row is a generated example. Alert state changes are stored only in this page session.</span></div>
    </div>
  );
}

function DetectionRow({ event, highlight, onClick }) {
  return (
    <button className={`detection-row ${highlight ? 'walkthrough-evidence-row' : ''}`} onClick={onClick}>
      <span className="detection-title-cell"><SeverityMark severity={event.severity} /><span><strong>{event.title}</strong><small><span className="mono">SID {event.ruleId}</span> · {event.ruleName}</small></span></span>
      <span className="detection-flow-cell"><span className="mono">{event.src}</span><ArrowRight size={12} /><span className="mono">{event.dst}</span><small>{event.protocol}</small></span>
      <span><span className={`severity-pill severity-${event.severity.toLowerCase()}`}>{event.severity}</span></span>
      <span><StatusPill status={event.status} /></span>
      <span className="detection-time-cell"><strong>{event.time}</strong><small>{event.ago}</small></span>
      <ChevronRight size={15} className="detection-row-chevron" />
    </button>
  );
}

function RulesPage({ rules, enabledRules, expandedRule, onToggle, onExpand, onAdd, onExport, onSimulate }) {
  return (
    <div className="page-content rules-page">
      <div className="rules-intro-card">
        <div className="rules-intro-icon"><Terminal size={19} /></div><div className="rules-intro-copy"><div className="panel-overline">SIGNATURE ENGINE · SURICATA / SNORT CONCEPTS</div><strong>Rules describe behavior—not a verdict.</strong><p>A signature matches observable traffic and emits an alert for review. These examples are illustrative and are not loaded into a live engine.</p></div>
        <div className="rules-intro-stats"><div><strong>{rules.length}</strong><span>EXAMPLES</span></div><div><strong>{enabledRules}</strong><span>ENABLED IN DEMO</span></div></div>
      </div>
      <div className="rules-toolbar"><div><div className="panel-overline">DETECTION LIBRARY</div><h2>Signature rules <span>{rules.length}</span></h2></div><div className="rules-toolbar-actions"><button className="button button-secondary" onClick={onExport}><Download size={15} /> Export sample .rules</button><button className="button button-primary" onClick={onAdd}><FilePlus2 size={15} /> New rule</button></div></div>
      <div className="rules-grid">
        {rules.map((rule) => <RuleCard key={rule.id} rule={rule} expanded={expandedRule === rule.id} onToggle={() => onToggle(rule.id)} onExpand={() => onExpand(rule.id)} onTry={() => onSimulate(rule.id === '1001003' ? 'dns' : rule.id === '1001002' ? 'scan' : 'ssh')} />)}
      </div>
      <div className="rule-learning-banner"><span className="rule-learning-icon"><CircleHelp size={16} /></span><div><strong>How to explain a signature</strong><span>Point to the action, protocol, direction, match conditions, message, and unique SID. A production sensor still needs tested rules, update policy, and tuning.</span></div><button onClick={() => onExpand(rules[0]?.id)}>View an example <ArrowRight size={13} /></button></div>
      <div className="disclaimer-line"><Shield size={14} /><span><strong>Local-only behavior:</strong> toggles and new rules update this prototype's state. They do not change a Suricata or Snort installation.</span></div>
    </div>
  );
}

function RuleCard({ rule, expanded, onToggle, onExpand, onTry }) {
  return (
    <article className={`panel rule-card ${!rule.enabled ? 'rule-card-disabled' : ''}`}>
      <div className="rule-card-top"><span className={`rule-category-icon group-${rule.group.toLowerCase().replaceAll(/[^a-z]+/g, '-')}`}><Radar size={17} /></span><span className="rule-group">{rule.group}</span><button className={`switch ${rule.enabled ? 'switch-on' : ''}`} role="switch" aria-checked={rule.enabled} aria-label={`${rule.enabled ? 'Disable' : 'Enable'} ${rule.name}`} onClick={onToggle}><span /></button></div>
      <div className="rule-card-body"><div className="rule-name-row"><h3>{rule.name}</h3><span className={`severity-pill severity-${rule.severity.toLowerCase()}`}>{rule.severity}</span></div><p>{rule.description}</p></div>
      <div className="rule-meta"><span><span className="meta-mono">SID {rule.id}</span></span><span><Activity size={13} /> {rule.hits} sample matches</span></div>
      {expanded && <div className="signature-box"><div className="signature-box-heading"><span><Terminal size={13} /> RULE SIGNATURE</span><span>EXAMPLE · NOT LOADED</span></div><code>{rule.signature}</code><p><InfoDot /> The simulator uses the rule ID to explain a match; this text is not executed by an IDS engine.</p></div>}
      <div className="rule-card-footer"><button className="text-button" onClick={onExpand}>{expanded ? <><ChevronDown size={13} /> Hide signature</> : <><Eye size={13} /> View signature</>}</button><button className="rule-try-button" onClick={onTry}><Play size={12} /> Try sample <ArrowRight size={12} /></button></div>
    </article>
  );
}

function InfoDot() { return <span className="inline-info-dot">i</span>; }

function ResponsePage({ events, responseEvent, logs, autoContain, onAutoContain, onSelect, onRun, onOpen }) {
  return (
    <div className="page-content response-page">
      <div className="response-policy-banner">
        <div className="policy-banner-mark"><ShieldCheck size={19} /></div><div className="policy-banner-copy"><div className="panel-overline">RESPONSE POLICY · DEMONSTRATION</div><strong>Keep a human in the loop.</strong><span>In production, a playbook should have explicit approvals, logging, and a tested rollback path.</span></div>
        <button className={`auto-contain-control ${autoContain ? 'auto-contain-on' : ''}`} onClick={onAutoContain} role="switch" aria-checked={autoContain}><span className="auto-contain-label"><strong>Auto-contain future high alerts</strong><small>{autoContain ? 'Demo policy enabled' : 'Manual approval required'}</small></span><span className="switch"><span /></span></button>
      </div>
      <div className="response-layout">
        <section className="panel incident-queue-panel">
          <div className="panel-heading"><div><div className="panel-overline">INCIDENT QUEUE</div><h2>Choose an alert</h2><p>Open or contained sample detections</p></div><span className="queue-count">{events.length}</span></div>
          <div className="incident-queue-list">
            {events.map((event) => <button key={event.id} className={`incident-queue-item ${responseEvent?.id === event.id ? 'incident-selected' : ''}`} onClick={() => onSelect(event.id)}>
              <SeverityMark severity={event.severity} /><span className="incident-queue-copy"><strong>{event.title}</strong><small>{event.id} · {event.src}</small></span><StatusPill status={event.status} /><ChevronRight size={13} />
            </button>)}
          </div>
          <button className="incident-simulate-link" onClick={() => onSelect(events[0]?.id)}><span><Sparkles size={14} /> Select newest sample</span><ArrowRight size={13} /></button>
        </section>

        <section className="panel playbook-panel">
          <div className="panel-heading playbook-heading"><div><div className="panel-overline"><span className="playbook-live-dot" /> PLAYBOOK SIMULATOR</div><h2>Contain & notify</h2><p>PB-NET-01 · safe actions shown for explanation only</p></div><span className="approval-chip"><LockKeyhole size={12} /> APPROVAL GATED</span></div>
          {responseEvent ? <>
            <div className="playbook-trigger"><div className="playbook-trigger-icon"><AlertTriangle size={16} /></div><div><span>TRIGGERING ALERT</span><strong>{responseEvent.title}</strong><small><span className="mono">{responseEvent.src}</span><ArrowRight size={11} /><span className="mono">{responseEvent.dst}</span> · {responseEvent.id}</small></div><button className="trigger-open" aria-label="Open alert details" onClick={() => onOpen(responseEvent.id)}><Eye size={15} /></button></div>
            <div className="playbook-steps">
              <div className={`playbook-step ${['Contained', 'Resolved'].includes(responseEvent.status) ? 'playbook-step-done' : 'playbook-step-ready'}`}><span className="playbook-step-icon"><Search size={14} /></span><span className="playbook-step-copy"><strong>Enrich the source</strong><small>Check reputation and prior activity</small></span><span className="step-state">{['Contained', 'Resolved'].includes(responseEvent.status) ? 'COMPLETE' : 'READY'}</span></div>
              <div className="playbook-step-connector" />
              <div className={`playbook-step ${['Contained', 'Resolved'].includes(responseEvent.status) ? 'playbook-step-done' : ''}`}><span className="playbook-step-icon"><Shield size={14} /></span><span className="playbook-step-copy"><strong>{responseEvent.src.startsWith('10.') ? 'Isolate the source endpoint' : 'Add to temporary blocklist'}</strong><small>{responseEvent.src.startsWith('10.') ? 'Simulated endpoint containment' : 'Simulated edge policy change'}</small></span><span className="step-state">{['Contained', 'Resolved'].includes(responseEvent.status) ? 'COMPLETE' : 'APPROVAL'}</span></div>
              <div className="playbook-step-connector" />
              <div className={`playbook-step ${['Contained', 'Resolved'].includes(responseEvent.status) ? 'playbook-step-done' : ''}`}><span className="playbook-step-icon"><Bell size={14} /></span><span className="playbook-step-copy"><strong>Notify the analyst</strong><small>Prepare a concise incident summary</small></span><span className="step-state">{['Contained', 'Resolved'].includes(responseEvent.status) ? 'QUEUED' : 'READY'}</span></div>
              <div className="playbook-step-connector" />
              <div className={`playbook-step ${['Contained', 'Resolved'].includes(responseEvent.status) ? 'playbook-step-done' : ''}`}><span className="playbook-step-icon"><Layers size={14} /></span><span className="playbook-step-copy"><strong>Preserve evidence</strong><small>Attach rule, flow, and event context</small></span><span className="step-state">{['Contained', 'Resolved'].includes(responseEvent.status) ? 'SAVED' : 'READY'}</span></div>
            </div>
            <div className="playbook-actions"><button className="button button-primary" onClick={onRun} disabled={['Contained', 'Resolved'].includes(responseEvent.status)}><ShieldCheck size={15} />{['Contained', 'Resolved'].includes(responseEvent.status) ? 'Playbook complete' : 'Run simulated playbook'}</button><span><LockKeyhole size={12} /> No firewall or endpoint action is connected</span></div>
          </> : <EmptyState title="No alert selected" body="Simulate a detection to preview a response playbook." />}
        </section>
      </div>

      <section className="panel response-log-panel">
        <div className="panel-heading response-log-heading"><div><div className="panel-overline">AUDIT TRAIL</div><h2>Response activity</h2><p>Every simulated action leaves a visible record</p></div><span className="audit-badge"><CheckCircle2 size={13} /> {logs.length} entries</span></div>
        <div className="response-log-list">{logs.slice(0, 6).map((log, index) => <div className="response-log-item" key={`${log.time}-${log.title}-${index}`}><div className={`log-type-icon log-type-${log.type}`}>{log.type === 'alert' ? <AlertTriangle size={14} /> : log.type === 'response' ? <ShieldCheck size={14} /> : log.type === 'review' ? <Eye size={14} /> : <Radio size={14} />}</div><span className="log-time mono">{log.time}</span><div className="log-copy"><strong>{log.title}</strong><span>{log.detail}</span></div><span className="log-recorded"><Check size={12} /> RECORDED</span></div>)}</div>
      </section>
      <div className="disclaimer-line"><Shield size={14} /><span><strong>Real-world note:</strong> connect response actions only through approved controls and validate them in a test environment first. This prototype performs no containment.</span></div>
    </div>
  );
}

function PresenterDrawer({ activeTab, guide, walkthroughOpen, walkthroughIndex, actionNote, onClose, onNavigate, onCopy }) {
  const currentIndex = NAV_ITEMS.findIndex((item) => item.id === activeTab);
  const nextTab = NAV_ITEMS[(currentIndex + 1) % NAV_ITEMS.length];
  const previousTab = NAV_ITEMS[(currentIndex - 1 + NAV_ITEMS.length) % NAV_ITEMS.length];
  return (
    <aside className="presenter-drawer" aria-label="Presenter notes">
      <div className="presenter-drawer-top"><span className="presenter-badge"><BookOpen size={13} /> PRESENTER NOTES</span><button className="icon-button" aria-label="Close presenter notes" onClick={onClose}><X size={17} /></button></div>
      <div className="presenter-progress"><span style={{ width: `${((currentIndex + 1) / NAV_ITEMS.length) * 100}%` }} /></div>
      <div className="presenter-section-count">SECTION {String(currentIndex + 1).padStart(2, '0')} <span>OF {String(NAV_ITEMS.length).padStart(2, '0')}</span></div>
      <h2>{guide.title}</h2><p className="presenter-intro">{guide.intro}</p>
      <div className="presenter-say-card"><div className="presenter-say-title"><span className="quote-mark"><BookOpen size={13} /></span> SYSTEM NARRATIVE</div><p>{guide.say}</p><button onClick={onCopy}>Copy explanation <span><Check size={12} /></span></button></div>
      {walkthroughOpen && <div className="presenter-action-card"><div className="presenter-action-heading"><span className="presenter-action-pulse" /> LIVE WALKTHROUGH · STEP {String(walkthroughIndex + 1).padStart(2, '0')}</div><p>{actionNote}</p></div>}
      <div className="presenter-talking-points"><div className="panel-overline">KEY POINTS</div>{guide.points.map((point, index) => <div className="talking-point" key={point}><span>{String(index + 1).padStart(2, '0')}</span><p>{point}</p></div>)}</div>
      <div className="presenter-nav"><button className="presenter-prev" onClick={() => onNavigate(previousTab.id)}><ArrowDownLeft size={14} /> Previous</button><button className="presenter-next" onClick={() => onNavigate(nextTab.id)}><span>Next: {nextTab.label}</span><ArrowRight size={14} /></button></div>
      <div className="presenter-footnote"><Sparkles size={13} /><span>This walkthrough is designed to explain the workflow, not claim a live security deployment.</span></div>
    </aside>
  );
}

function SimulationModal({ selectedScenario, rules, onSelect, onClose, onRun }) {
  const scenario = SCENARIOS.find((item) => item.id === selectedScenario) || SCENARIOS[0];
  const matchingRule = rules.find((rule) => rule.id === scenario.ruleId);
  const ruleEnabled = matchingRule?.enabled !== false;
  return (
    <ModalFrame onClose={onClose} width="wide">
      <div className="modal-eyebrow"><span className="modal-eyebrow-icon"><Zap size={14} /></span> SIMULATION LAB · STEP 1 OF 2</div>
      <div className="modal-title-row"><div><h2>Generate a detection</h2><p>Choose a sample threat to see how the IDS workflow responds.</p></div><button className="icon-button modal-close" onClick={onClose} aria-label="Close"><X size={17} /></button></div>
      <div className="scenario-grid">{SCENARIOS.map((item) => {
        const Icon = item.icon;
        return <button key={item.id} className={`scenario-card ${selectedScenario === item.id ? 'scenario-selected' : ''}`} onClick={() => onSelect(item.id)}>
          <div className="scenario-card-top"><span className={`scenario-icon scenario-${item.id}`}><Icon size={17} /></span><span className={`severity-pill severity-${item.severity.toLowerCase()}`}>{item.severity}</span>{selectedScenario === item.id && <span className="scenario-check"><Check size={12} /></span>}</div>
          <strong>{item.title}</strong><span className="scenario-category">{item.category}</span><p>{item.description}</p><span className="scenario-rule"><Radar size={12} /> SID {item.ruleId} · {item.ruleName}</span>
        </button>;
      })}</div>
      <div className={`scenario-preview ${ruleEnabled ? '' : 'scenario-preview-warning'}`}><div className="scenario-preview-icon">{ruleEnabled ? <Eye size={16} /> : <AlertTriangle size={16} />}</div><div><strong>{ruleEnabled ? 'What you will see' : 'Matching rule is paused'}</strong><span>{ruleEnabled ? 'A sample flow is added, the matching rule is named, and an alert appears in the detection queue. No packets are sent or captured.' : `${scenario.ruleName} is disabled. Simulating this pattern will add an observed flow but will not create an alert. Re-enable the rule to test a match.`}</span></div></div>
      <div className="modal-footer"><button className="button button-secondary" onClick={onClose}>Cancel</button><button className="button button-primary" onClick={onRun}><Zap size={15} /> Simulate {scenario.title} <ArrowRight size={14} /></button></div>
    </ModalFrame>
  );
}

function EventModal({ event, onClose, onStatus, onRespond }) {
  const isFinal = ['Contained', 'Resolved'].includes(event.status);
  return (
    <ModalFrame onClose={onClose} width="regular">
      <div className="modal-eyebrow"><span className={`modal-severity-dot severity-dot-${event.severity.toLowerCase()}`} /> DETECTION DETAIL · {event.id}</div>
      <div className="modal-title-row"><div><h2>{event.title}</h2><p>{event.detail}</p></div><button className="icon-button modal-close" onClick={onClose} aria-label="Close"><X size={17} /></button></div>
      <div className="event-modal-tags"><span className={`severity-pill severity-${event.severity.toLowerCase()}`}>{event.severity} severity</span><StatusPill status={event.status} /><span className="confidence-label"><Eye size={12} /> {event.confidence}</span></div>
      <div className="event-facts-grid"><div><span>SOURCE</span><strong className="mono">{event.src}:{event.srcPort}</strong></div><div><span>DESTINATION</span><strong className="mono">{event.dst}:{event.dstPort}</strong></div><div><span>PROTOCOL</span><strong>{event.protocol}</strong></div><div><span>DETECTED</span><strong>{event.time} <small>· {event.ago}</small></strong></div></div>
      <div className="event-explanation"><div className="event-explanation-heading"><Radar size={15} /><strong>Why this alert fired</strong><span>SID {event.ruleId}</span></div><p>{event.explanation}</p></div>
      <div className="event-recommendation"><div><span className="recommendation-icon"><CheckCircle2 size={15} /></span><strong>Suggested analyst check</strong></div><p>{event.recommendation}</p></div>
      <div className="event-modal-rule"><span><Terminal size={12} /> MATCHED RULE · {event.ruleName}</span><code>{event.signature}</code></div>
      <div className="modal-footer event-modal-footer"><button className="button button-secondary" onClick={onClose}>Close detail</button><div>{!isFinal && event.status !== 'Investigating' && <button className="button button-secondary" onClick={() => onStatus(event.id, 'Investigating', `${event.id} assigned for analyst review. This only changes the sample alert state.`)}><Eye size={14} /> Investigate</button>}<button className="button button-primary" onClick={() => onRespond(event.id)}><ShieldCheck size={14} /> Open response playbook</button></div></div>
    </ModalFrame>
  );
}

function PacketModal({ packet, onClose, onEvent }) {
  return (
    <ModalFrame onClose={onClose} width="regular">
      <div className="modal-eyebrow"><span className="modal-eyebrow-icon"><Activity size={14} /></span> FLOW INSPECTOR · {packet.id}</div>
      <div className="modal-title-row"><div><h2>{packet.summary}</h2><p>Sample metadata view · payload is not captured in this prototype.</p></div><button className="icon-button modal-close" onClick={onClose} aria-label="Close"><X size={17} /></button></div>
      <div className="packet-detail-callout"><span className={`packet-detail-result ${packet.result === 'Flagged' ? 'result-flagged' : ''}`}><i /> {packet.result}</span><span className="packet-detail-time"><Clock3 size={13} /> {packet.time}</span><span className="packet-detail-bytes">{packet.bytes}</span></div>
      <div className="packet-flow-visual"><div><span>SOURCE</span><strong className="mono">{packet.src}</strong></div><ArrowRight size={19} /><div><span>DESTINATION</span><strong className="mono">{packet.dst}</strong></div></div>
      <div className="packet-modal-facts"><div><span>PROTOCOL</span><strong><ProtocolBadge protocol={packet.protocol} /></strong></div><div><span>FLOW RESULT</span><strong>{packet.result === 'Flagged' ? 'Matched a sample rule' : 'No sample rule matched'}</strong></div><div><span>INSPECTION POINT</span><strong>CORE-GW-01 · edge0</strong></div></div>
      <div className="packet-modal-note"><InfoDot /><span>A production sensor could record additional flow fields, depending on configuration and privacy policy.</span></div>
      <div className="modal-footer"><button className="button button-secondary" onClick={onClose}>Close inspector</button>{packet.eventId && <button className="button button-primary" onClick={() => { onClose(); onEvent(packet.eventId); }}><Eye size={14} /> Open matching alert</button>}</div>
    </ModalFrame>
  );
}

function RuleModal({ onClose, onSave }) {
  const [name, setName] = useState('');
  const [group, setGroup] = useState('Custom detection');
  const [severity, setSeverity] = useState('Medium');
  const [protocol, setProtocol] = useState('tcp');
  const [description, setDescription] = useState('');
  const valid = name.trim().length > 2;
  return (
    <ModalFrame onClose={onClose} width="regular">
      <div className="modal-eyebrow"><span className="modal-eyebrow-icon"><FilePlus2 size={14} /></span> RULE BUILDER · DEMO ONLY</div>
      <div className="modal-title-row"><div><h2>Draft a detection rule</h2><p>Create an example signature to explain how a rule is structured.</p></div><button className="icon-button modal-close" onClick={onClose} aria-label="Close"><X size={17} /></button></div>
      <form className="rule-form" onSubmit={(event) => { event.preventDefault(); if (valid) onSave({ name, group, severity, protocol, description }); }}>
        <label>Rule name<input value={name} onChange={(event) => setName(event.target.value)} placeholder="e.g. Unexpected admin port" maxLength={64} required /></label>
        <label>What should the analyst know?<textarea value={description} onChange={(event) => setDescription(event.target.value)} placeholder="Describe the network behavior this signature represents" rows="3" maxLength={180} /></label>
        <div className="form-row"><label>Category<select value={group} onChange={(event) => setGroup(event.target.value)}><option>Custom detection</option><option>Reconnaissance</option><option>Access abuse</option><option>Policy violation</option><option>Command & control</option></select></label><label>Priority<select value={severity} onChange={(event) => setSeverity(event.target.value)}><option>High</option><option>Medium</option><option>Low</option></select></label></div>
        <label>Example protocol<select value={protocol} onChange={(event) => setProtocol(event.target.value)}><option value="tcp">TCP</option><option value="udp">UDP</option><option value="http">HTTP</option><option value="dns">DNS</option></select></label>
        <div className="rule-form-explainer"><Terminal size={14} /><span>A sample signature will be generated with a unique SID. This rule is added to the local UI only; no engine will execute it.</span></div>
        <div className="modal-footer"><button type="button" className="button button-secondary" onClick={onClose}>Cancel</button><button type="submit" className="button button-primary" disabled={!valid}><Plus size={15} /> Add demo rule</button></div>
      </form>
    </ModalFrame>
  );
}

function ModalFrame({ children, width = 'regular', onClose }) {
  return <div className="modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose(); }}><section className={`modal-card modal-${width}`} role="dialog" aria-modal="true">{children}</section></div>;
}

function ToastStack({ items, onRemove }) {
  return <div className="toast-stack" aria-live="polite" aria-atomic="false">{items.map((item) => <Toast key={item.id} item={item} onRemove={onRemove} />)}</div>;
}

function Toast({ item, onRemove }) {
  const Icon = item.tone === 'success' ? CheckCircle2 : item.tone === 'warning' ? AlertTriangle : Activity;
  return <div className={`toast toast-${item.tone}`} role="status"><span className="toast-icon"><Icon size={16} /></span><span className="toast-content"><strong>{item.title}</strong><small>{item.message}</small></span><button aria-label="Dismiss notification" onClick={() => onRemove(item.id)}><X size={14} /></button><div className="toast-progress" /></div>;
}

function StatusPill({ status }) {
  const className = status.toLowerCase().replaceAll(' ', '-');
  return <span className={`status-pill status-${className}`}><i />{status}</span>;
}

function SeverityMark({ severity }) {
  return <span className={`severity-mark severity-mark-${severity.toLowerCase()}`}><AlertTriangle size={13} /></span>;
}

function ProtocolBadge({ protocol }) {
  const className = protocol.toLowerCase().replaceAll(/[^a-z]+/g, '-');
  return <span className={`protocol-badge protocol-${className}`}>{protocol}</span>;
}

function EmptyState({ title, body }) {
  return <div className="empty-state"><span><Search size={17} /></span><strong>{title}</strong><p>{body}</p></div>;
}

export default App;
