import React, { useState, useMemo } from "react";
import { Member, SystemAuditLog, AdminNotification, SupportTicket, LearningCourse, PartyEvent } from "../types";
import { safePrintHtml } from "../lib/printUtils";
import { escapeHtml, downloadCsvBlob, getInitials } from "../utils/htmlEscape";
import AdminMemberModal from "./AdminMemberModal";
import ConfirmModal from "./ConfirmModal";
import { 
  Users, CheckCircle, ShieldAlert, Clock, Search, 
  Trash2, CheckSquare, ChevronRight, AlertTriangle, Compass, 
  Bell, Check, Download, Printer, QrCode, HelpCircle, 
  Send, Plus, Edit3, DollarSign, Square, CheckCircle2, X
} from "lucide-react";

const KNOWN_COMMITTEES = [
  "Comité do MPLA na Cidade do Cabo",
  "Comité de Johannesburg Central",
  "Comité de Johannesburg",
  "Comité de Cape Town",
  "Comité de Pretoria",
  "Comité de Durban",
  "Comité de Luanda"
];

interface AdminDashboardProps {
  members: Member[];
  auditLogs: SystemAuditLog[];
  notifications?: AdminNotification[];
  tickets?: SupportTicket[];
  courses?: LearningCourse[];
  events?: PartyEvent[];
  onMarkNotificationAsRead?: (id: string) => void;
  onClearAllNotifications?: () => void;
  onCreateMember?: (data: Partial<Member> & { password?: string }) => Promise<boolean>;
  onUpdateMember: (id: string, updatedData: Partial<Member>) => Promise<boolean> | void;
  onBulkUpdateMembers?: (ids: string[], action: string, value?: string) => Promise<boolean>;
  onWaiveDues?: (id: string) => Promise<boolean>;
  onResetMemberPassword?: (id: string, newPassword: string) => Promise<boolean>;
  onDeleteMember: (id: string) => Promise<void> | void;
  onReplyTicket?: (ticketId: string, text: string) => void;
  onUpdateTicketStatus?: (ticketId: string, status: SupportTicket["status"], assignedOfficer?: string) => void;
  onOpenScanner?: () => void;
}

function MemberAvatar({ photo, name, size = "md" }: { photo?: string; name?: string; size?: "sm" | "md" | "lg" }) {
  const cls = size === "sm" ? "w-5 h-5 text-[9px]" : size === "lg" ? "w-12 h-12 text-sm" : "w-9 h-9 text-[11px]";
  if (photo) {
    return (
      <img
        src={photo}
        alt={name || "Militante"}
        className={`${cls} rounded-full object-cover border border-slate-200 shadow-xs shrink-0`}
        referrerPolicy="no-referrer"
      />
    );
  }
  return (
    <div className={`${cls} rounded-full bg-[#C8102E] text-white font-bold flex items-center justify-center border border-slate-200 shadow-xs shrink-0`}>
      {getInitials(name)}
    </div>
  );
}

export default function AdminDashboard({
  members,
  auditLogs,
  notifications = [],
  tickets = [],
  courses = [],
  events = [],
  onMarkNotificationAsRead,
  onClearAllNotifications,
  onCreateMember,
  onUpdateMember,
  onBulkUpdateMembers,
  onWaiveDues,
  onResetMemberPassword,
  onDeleteMember,
  onReplyTicket,
  onUpdateTicketStatus,
  onOpenScanner
}: AdminDashboardProps) {
  const [activeSubTab, setActiveSubTab] = useState<"members" | "registration" | "tickets" | "notifications" | "hierarchy" | "audit">("members");

  // Filter/Search states for Member Management
  const [memberSearch, setMemberSearch] = useState("");
  const [provinceFilter, setProvinceFilter] = useState("All");
  const [statusFilter, setStatusFilter] = useState("All");
  const [wingFilter, setWingFilter] = useState("All");

  // Bulk selection state
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [bulkCommittee, setBulkCommittee] = useState("");
  const [bulkLevel, setBulkLevel] = useState("Standard");
  const [bulkLoading, setBulkLoading] = useState(false);

  // Member Create / Edit modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [modalMode, setModalMode] = useState<"create" | "edit">("create");
  const [editingMemberId, setEditingMemberId] = useState<string | null>(null);

  // Confirm modal state (replaces window.confirm)
  const [confirmState, setConfirmState] = useState<{
    open: boolean;
    title: string;
    message: string;
    confirmLabel: string;
    variant: "danger" | "warning" | "primary";
    onConfirm: () => Promise<void> | void;
  }>({
    open: false,
    title: "",
    message: "",
    confirmLabel: "Confirmar",
    variant: "danger",
    onConfirm: () => {}
  });

  // Ticket management state
  const [ticketStatusFilter, setTicketStatusFilter] = useState<"All" | "Open" | "In Progress" | "Resolved" | "Closed">("All");
  const [ticketSearch, setTicketSearch] = useState("");
  const [selectedTicketId, setSelectedTicketId] = useState<string | null>(null);
  const [officerReplyText, setOfficerReplyText] = useState("");

  // Selected region in dynamic geographic explorer
  const [selectedProvince, setSelectedProvince] = useState<string>("");
  const [selectedMuni, setSelectedMuni] = useState<string>("");

  // Dynamic lists from live members
  const provinceOptions = useMemo(() => {
    const set = new Set<string>();
    members.forEach(m => {
      if (m.province) set.add(m.province);
    });
    return Array.from(set).sort();
  }, [members]);

  const committeeOptions = useMemo(() => {
    const set = new Set<string>(KNOWN_COMMITTEES);
    members.forEach(m => {
      if (m.committee) set.add(m.committee);
    });
    return Array.from(set).sort();
  }, [members]);

  // Dynamic geographic hierarchy computed directly from real member records
  const geoHierarchy = useMemo(() => {
    const tree: Record<string, Record<string, Record<string, number>>> = {};
    members.forEach(m => {
      const prov = m.province || "Não Especificada";
      const muni = m.municipality || "Não Especificado";
      const comm = m.committee || "Sem Comité Atribuído";
      if (!tree[prov]) tree[prov] = {};
      if (!tree[prov][muni]) tree[prov][muni] = {};
      tree[prov][muni][comm] = (tree[prov][muni][comm] || 0) + 1;
    });
    return tree;
  }, [members]);

  const activeProvince = selectedProvince && geoHierarchy[selectedProvince]
    ? selectedProvince
    : Object.keys(geoHierarchy)[0] || "";
  const activeMuni = activeProvince && selectedMuni && geoHierarchy[activeProvince]?.[selectedMuni]
    ? selectedMuni
    : (activeProvince ? Object.keys(geoHierarchy[activeProvince])[0] || "" : "");

  // KPI Calculations
  const totalMembers = members.length;
  const activeCount = members.filter(m => m.status === "Active").length;
  const pendingCount = members.filter(m => m.status === "Pending Verification").length;
  const suspendedCount = members.filter(m => m.status === "Suspended").length;
  const totalOutstanding = members.reduce((sum, m) => sum + (Number(m.outstandingBalance) || 0), 0);

  // Filtered members list
  const filteredMembers = useMemo(() => {
    const q = memberSearch.trim().toLowerCase();
    return members.filter(m => {
      const matchesSearch = !q ||
        (m.fullName || "").toLowerCase().includes(q) ||
        (m.membershipNo || "").toLowerCase().includes(q) ||
        (m.nationalId || "").toLowerCase().includes(q) ||
        (m.email || "").toLowerCase().includes(q) ||
        (m.mobile || "").toLowerCase().includes(q) ||
        (m.committee || "").toLowerCase().includes(q) ||
        (m.province || "").toLowerCase().includes(q);
      const matchesProvince = provinceFilter === "All" || m.province === provinceFilter;
      const matchesStatus = statusFilter === "All" || m.status === statusFilter;
      const matchesWing = wingFilter === "All" || (m.organizationWing || "Militante") === wingFilter;
      return matchesSearch && matchesProvince && matchesStatus && matchesWing;
    });
  }, [members, memberSearch, provinceFilter, statusFilter, wingFilter]);

  const pendingRegistrations = members.filter(m => m.status === "Pending Verification");
  const unreadNotifCount = notifications.filter(n => !n.read).length;
  const openTicketsCount = tickets.filter(t => t.status === "Open" || t.status === "In Progress").length;

  const editingMember = editingMemberId ? members.find(m => m.id === editingMemberId) || null : null;

  const allFilteredSelected = filteredMembers.length > 0 && filteredMembers.every(m => selectedIds.includes(m.id));

  const toggleSelectAllFiltered = () => {
    if (allFilteredSelected) {
      setSelectedIds(prev => prev.filter(id => !filteredMembers.some(m => m.id === id)));
    } else {
      const next = new Set(selectedIds);
      filteredMembers.forEach(m => next.add(m.id));
      setSelectedIds(Array.from(next));
    }
  };

  const toggleSelectOne = (id: string) => {
    setSelectedIds(prev => prev.includes(id) ? prev.filter(x => x !== id) : [...prev, id]);
  };

  const runBulkAction = async (action: string, value?: string) => {
    if (!onBulkUpdateMembers || selectedIds.length === 0) return;
    setBulkLoading(true);
    const ok = await onBulkUpdateMembers(selectedIds, action, value);
    setBulkLoading(false);
    if (ok) {
      setSelectedIds([]);
      setBulkCommittee("");
    }
  };

  const openCreateModal = () => {
    setModalMode("create");
    setEditingMemberId(null);
    setModalOpen(true);
  };

  const openEditModal = (id: string) => {
    setModalMode("edit");
    setEditingMemberId(id);
    setModalOpen(true);
  };

  const handleModalSave = async (data: Partial<Member> & { password?: string }): Promise<boolean> => {
    if (modalMode === "create") {
      if (!onCreateMember) return false;
      return onCreateMember(data);
    }
    if (!editingMemberId) return false;
    const res = await onUpdateMember(editingMemberId, data);
    return res !== false;
  };

  // Safe Export functions
  const exportMembersCSV = () => {
    const headers = [
      "ID", "N_Militante", "Nome_Completo", "BI_Passaporte", "Tipo_Doc",
      "Email", "Telemovel", "Estrutura", "Nivel_Militancia", "Nivel",
      "Comite", "Provincia", "Estado", "Quota_Atraso_ZAR", "Estado_Cartao"
    ];
    const rows = filteredMembers.map(m => [
      m.id,
      m.membershipNo,
      m.fullName,
      m.nationalId,
      m.idType || "BI",
      m.email,
      m.mobile,
      m.organizationWing || "Militante",
      m.militancyLevel || "Militante",
      m.membershipLevel,
      m.committee,
      m.province,
      m.status,
      Number(m.outstandingBalance) || 0,
      m.physicalCardStatus
    ]);
    downloadCsvBlob(`mpla_lista_militantes_${new Date().toISOString().split("T")[0]}.csv`, headers, rows);
  };

  const exportMembersPDF = () => {
    const todayStr = escapeHtml(new Date().toLocaleDateString("pt-PT"));
    const memberRows = filteredMembers.map((m, idx) => `
      <tr>
        <td style="padding: 8px; border-bottom: 1px solid #e2e8f0; font-size: 11px;">${idx + 1}</td>
        <td style="padding: 8px; border-bottom: 1px solid #e2e8f0; font-size: 11px; font-weight: bold; font-family: monospace; color: #C8102E;">${escapeHtml(m.membershipNo)}</td>
        <td style="padding: 8px; border-bottom: 1px solid #e2e8f0; font-size: 11px; font-weight: bold;">${escapeHtml(m.fullName)}</td>
        <td style="padding: 8px; border-bottom: 1px solid #e2e8f0; font-size: 11px; font-family: monospace;">${escapeHtml(m.idType || "BI")}: ${escapeHtml(m.nationalId)}</td>
        <td style="padding: 8px; border-bottom: 1px solid #e2e8f0; font-size: 11px;">${escapeHtml(m.organizationWing || "Militante")}</td>
        <td style="padding: 8px; border-bottom: 1px solid #e2e8f0; font-size: 11px;">${escapeHtml(m.committee)}</td>
        <td style="padding: 8px; border-bottom: 1px solid #e2e8f0; font-size: 11px;">${escapeHtml(m.province)}</td>
        <td style="padding: 8px; border-bottom: 1px solid #e2e8f0; font-size: 11px; font-weight: bold;">${escapeHtml(m.status)}</td>
      </tr>
    `).join("");

    const reportHtml = `
      <!DOCTYPE html>
      <html>
        <head>
          <title>Relatório Oficial de Militantes - MPLA</title>
          <style>
            body { font-family: system-ui, sans-serif; color: #0f172a; margin: 20px; }
            .header { border-bottom: 2px solid #C8102E; padding-bottom: 12px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: center; }
            h1 { color: #C8102E; font-size: 18px; margin: 0; text-transform: uppercase; }
            p { margin: 4px 0; font-size: 11px; color: #64748b; }
            table { width: 100%; border-collapse: collapse; margin-top: 15px; }
            th { background: #f8fafc; text-align: left; padding: 8px; font-size: 10px; text-transform: uppercase; color: #475569; border-bottom: 2px solid #cbd5e1; }
            .footer { margin-top: 30px; font-size: 10px; color: #94a3b8; text-align: center; border-top: 1px solid #e2e8f0; padding-top: 10px; }
          </style>
        </head>
        <body>
          <div class="header">
            <div>
              <h1>MPLA • Relatório Oficial de Militantes</h1>
              <p>Comité do Partido • Seção de Gestão de Ficheiro de Membros</p>
            </div>
            <div style="text-align: right;">
              <p>Data do Relatório: <strong>${todayStr}</strong></p>
              <p>Total de Registos: <strong>${filteredMembers.length}</strong></p>
            </div>
          </div>
          <table>
            <thead>
              <tr>
                <th>#</th>
                <th>Nº Militante</th>
                <th>Nome Completo</th>
                <th>Documento</th>
                <th>Estrutura</th>
                <th>Comité</th>
                <th>Província</th>
                <th>Estado</th>
              </tr>
            </thead>
            <tbody>${memberRows}</tbody>
          </table>
          <div class="footer">
            Documento Oficial Emitido pelo Sistema Central do MPLA. Desenvolvido por Neuro AI Development (neuroaidev.co.za).
          </div>
        </body>
      </html>
    `;
    safePrintHtml(reportHtml, "Relatório Oficial de Militantes - MPLA");
  };

  const exportAuditLogsCSV = () => {
    const headers = ["ID", "Data_Hora", "Utilizador", "Role", "Acao", "Detalhes"];
    const rows = auditLogs.map(l => [
      l.id,
      l.timestamp,
      l.user || "",
      l.role || "",
      l.action || "",
      l.details || ""
    ]);
    downloadCsvBlob(`mpla_logs_auditoria_${new Date().toISOString().split("T")[0]}.csv`, headers, rows);
  };

  const exportAuditLogsPDF = () => {
    const todayStr = escapeHtml(new Date().toLocaleDateString("pt-PT"));
    const logRows = auditLogs.map((l, idx) => `
      <tr>
        <td style="padding: 8px; border-bottom: 1px solid #e2e8f0; font-size: 10px;">${idx + 1}</td>
        <td style="padding: 8px; border-bottom: 1px solid #e2e8f0; font-size: 10px; font-family: monospace;">${escapeHtml(new Date(l.timestamp).toLocaleString("pt-PT"))}</td>
        <td style="padding: 8px; border-bottom: 1px solid #e2e8f0; font-size: 10px; font-weight: bold;">${escapeHtml(l.user)} (${escapeHtml(l.role)})</td>
        <td style="padding: 8px; border-bottom: 1px solid #e2e8f0; font-size: 10px; color: #C8102E; font-weight: bold;">${escapeHtml(l.action)}</td>
        <td style="padding: 8px; border-bottom: 1px solid #e2e8f0; font-size: 10px;">${escapeHtml(l.details)}</td>
      </tr>
    `).join("");

    const auditHtml = `
      <!DOCTYPE html>
      <html>
        <head>
          <title>Relatório Oficial de Auditoria e Segurança - MPLA</title>
          <style>
            body { font-family: system-ui, sans-serif; color: #0f172a; margin: 20px; }
            .header { border-bottom: 2px solid #C8102E; padding-bottom: 12px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: center; }
            h1 { color: #C8102E; font-size: 18px; margin: 0; text-transform: uppercase; }
            p { margin: 4px 0; font-size: 11px; color: #64748b; }
            table { width: 100%; border-collapse: collapse; margin-top: 15px; }
            th { background: #f8fafc; text-align: left; padding: 8px; font-size: 10px; text-transform: uppercase; color: #475569; border-bottom: 2px solid #cbd5e1; }
            .footer { margin-top: 30px; font-size: 10px; color: #94a3b8; text-align: center; border-top: 1px solid #e2e8f0; padding-top: 10px; }
          </style>
        </head>
        <body>
          <div class="header">
            <div>
              <h1>MPLA • Relatório de Auditoria & Segurança</h1>
              <p>Livro de Registos Imutáveis do Sistema Central</p>
            </div>
            <div style="text-align: right;">
              <p>Data do Relatório: <strong>${todayStr}</strong></p>
              <p>Total de Registos: <strong>${auditLogs.length}</strong></p>
            </div>
          </div>
          <table>
            <thead>
              <tr>
                <th>#</th>
                <th>Data & Hora</th>
                <th>Utilizador</th>
                <th>Ação</th>
                <th>Detalhes</th>
              </tr>
            </thead>
            <tbody>${logRows}</tbody>
          </table>
          <div class="footer">
            Relatório de Auditoria Gerado pelo Sistema MPLA CAPE.
          </div>
        </body>
      </html>
    `;
    safePrintHtml(auditHtml, "Relatório Oficial de Auditoria e Segurança - MPLA");
  };

  return (
    <div className="space-y-8" id="admin-dashboard-panel">
      {/* Super Admin KPI Row */}
      <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-5 gap-4">
        {[
          { label: "Total de Militantes", count: totalMembers, desc: "Registados a nível nacional e diáspora", icon: Users, color: "text-[#D3122A] bg-red-50" },
          { label: "Estado Ativo", count: activeCount, desc: "Credenciais verificadas", icon: CheckCircle, color: "text-emerald-600 bg-emerald-50" },
          { label: "Aprovações Pendentes", count: pendingCount, desc: "Fila de validação", icon: Clock, color: "text-amber-600 bg-amber-50" },
          { label: "Registos Suspensos", count: suspendedCount, desc: "Sinalizados ou arquivados", icon: ShieldAlert, color: "text-rose-600 bg-rose-50" },
          { label: "Quotas Pendentes", count: `R${totalOutstanding.toLocaleString("pt-PT")}`, desc: "Saldos em atraso", icon: AlertTriangle, color: "text-[#D3122A] bg-red-50" }
        ].map((kpi, idx) => (
          <div key={idx} className="bg-white p-5 rounded-xl border border-slate-200 shadow-xs flex flex-col justify-between">
            <div className="flex justify-between items-start gap-2">
              <div>
                <p className="text-[10px] uppercase font-mono tracking-wider text-slate-400 font-bold">{kpi.label}</p>
                <p className="text-xl lg:text-2xl font-display font-extrabold text-slate-800 tracking-tight mt-1 font-mono">{kpi.count}</p>
              </div>
              <div className={`p-2 rounded-xl ${kpi.color}`}>
                <kpi.icon className="w-4.5 h-4.5" />
              </div>
            </div>
            <p className="text-[10px] text-slate-400 mt-3 font-mono">{kpi.desc}</p>
          </div>
        ))}
      </div>

      {/* Admin Operations Sub-Tab Navigation */}
      <div className="border-b border-slate-200 flex flex-wrap gap-2 pt-2 text-xs font-semibold">
        {[
          { key: "members", label: "Gestão de Militantes", icon: Users },
          { key: "registration", label: "Aprovações Pendentes", badge: pendingRegistrations.length, icon: CheckSquare },
          { key: "tickets", label: "Apoio & Reclamações", badge: openTicketsCount, icon: HelpCircle },
          { key: "notifications", label: "Notificações do Sistema", badge: unreadNotifCount, icon: Bell },
          { key: "hierarchy", label: "Estrutura Geográfica", icon: Compass },
          { key: "audit", label: "Registo de Auditoria", icon: Clock }
        ].map((subTab) => (
          <button
            key={subTab.key}
            onClick={() => setActiveSubTab(subTab.key as any)}
            className={`px-4 py-2.5 border-b-2 font-bold transition flex items-center gap-2 cursor-pointer ${
              activeSubTab === subTab.key
                ? "border-[#D3122A] text-[#D3122A] font-bold"
                : "border-transparent text-slate-500 hover:text-slate-800"
            }`}
          >
            <subTab.icon className="w-4 h-4" />
            {subTab.label}
            {subTab.badge !== undefined && subTab.badge > 0 && (
              <span className="px-1.5 py-0.5 bg-rose-500 text-white rounded-full text-[9px] font-bold font-mono">
                {subTab.badge}
              </span>
            )}
          </button>
        ))}
      </div>

      {activeSubTab === "members" && (
        <div className="bg-white rounded-xl border border-slate-200 shadow-sm p-6 space-y-5">
          {/* Header & Actions */}
          <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4 pb-4 border-b border-slate-100">
            <div>
              <h3 className="font-display font-extrabold text-slate-900 text-sm">Ficheiro Geral de Militantes</h3>
              <p className="text-xs text-slate-500 mt-0.5">Controlo total sobre criação, edição de perfil, permissões, quotas, cartões e palavras-passe.</p>
            </div>
            
            <div className="flex flex-wrap items-center gap-2">
              {onCreateMember && (
                <button
                  onClick={openCreateModal}
                  className="px-3.5 py-2 bg-[#C8102E] hover:bg-[#a60c24] text-white rounded-xl text-xs font-bold transition flex items-center gap-1.5 cursor-pointer shadow-xs"
                >
                  <Plus className="w-3.5 h-3.5" />
                  Novo Militante
                </button>
              )}
              {onOpenScanner && (
                <button
                  onClick={onOpenScanner}
                  className="px-3 py-2 bg-slate-900 hover:bg-slate-800 text-white rounded-xl text-xs font-bold transition flex items-center gap-1.5 cursor-pointer shadow-xs"
                >
                  <QrCode className="w-3.5 h-3.5 text-[#FFCC00]" />
                  Validar QR
                </button>
              )}
              <button
                onClick={exportMembersCSV}
                className="px-3 py-2 bg-slate-100 hover:bg-slate-200 text-slate-800 rounded-xl text-xs font-bold transition flex items-center gap-1.5 cursor-pointer border border-slate-200"
              >
                <Download className="w-3.5 h-3.5 text-slate-600" />
                CSV
              </button>
              <button
                onClick={exportMembersPDF}
                className="px-3 py-2 bg-slate-100 hover:bg-slate-200 text-slate-800 rounded-xl text-xs font-bold transition flex items-center gap-1.5 cursor-pointer border border-slate-200"
              >
                <Printer className="w-3.5 h-3.5 text-slate-600" />
                PDF
              </button>
            </div>
          </div>

          {/* Filters Bar */}
          <div className="flex flex-col lg:flex-row gap-3 justify-between">
            <div className="relative flex-1 max-w-md">
              <Search className="w-4 h-4 absolute left-3.5 top-3 text-slate-400" />
              <input
                type="text"
                placeholder="Pesquisar por nome, nº cartão, BI, email, telefone ou comité..."
                value={memberSearch}
                onChange={(e) => setMemberSearch(e.target.value)}
                className="w-full pl-10 pr-4 py-2.5 bg-slate-50 border border-slate-200 rounded-xl text-xs focus:ring-1 focus:ring-[#D3122A] outline-none"
              />
            </div>

            <div className="flex flex-wrap gap-2.5 text-xs">
              <select
                value={provinceFilter}
                onChange={(e) => setProvinceFilter(e.target.value)}
                className="px-3 py-2 bg-slate-50 border border-slate-200 rounded-xl outline-none"
              >
                <option value="All">Todas as Províncias/Regiões</option>
                {provinceOptions.map(p => (
                  <option key={p} value={p}>{p}</option>
                ))}
              </select>

              <select
                value={wingFilter}
                onChange={(e) => setWingFilter(e.target.value)}
                className="px-3 py-2 bg-slate-50 border border-slate-200 rounded-xl outline-none"
              >
                <option value="All">Todas as Estruturas</option>
                <option value="Militante">MPLA (Militante)</option>
                <option value="JMPLA">JMPLA</option>
                <option value="OMA">OMA</option>
              </select>

              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="px-3 py-2 bg-slate-50 border border-slate-200 rounded-xl outline-none"
              >
                <option value="All">Todos os Estados</option>
                <option value="Active">Ativo</option>
                <option value="Pending Verification">Verificação Pendente</option>
                <option value="Suspended">Suspenso</option>
                <option value="Inactive">Inativo</option>
              </select>
            </div>
          </div>

          {/* Bulk Action Bar */}
          {selectedIds.length > 0 && onBulkUpdateMembers && (
            <div className="p-3.5 bg-slate-900 text-white rounded-xl flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="flex items-center gap-2 font-bold">
                <CheckCircle2 className="w-4 h-4 text-[#FFCC00]" />
                <span>{selectedIds.length} militante(s) selecionado(s)</span>
                <button
                  onClick={() => setSelectedIds([])}
                  className="text-slate-400 hover:text-white ml-1 cursor-pointer"
                  title="Limpar seleção"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  disabled={bulkLoading}
                  onClick={() => runBulkAction("approve")}
                  className="px-2.5 py-1.5 bg-emerald-600 hover:bg-emerald-700 rounded-lg font-bold cursor-pointer disabled:opacity-50"
                >
                  Aprovar / Ativar
                </button>
                <button
                  disabled={bulkLoading}
                  onClick={() => runBulkAction("suspend")}
                  className="px-2.5 py-1.5 bg-amber-600 hover:bg-amber-700 rounded-lg font-bold cursor-pointer disabled:opacity-50"
                >
                  Suspender
                </button>
                <button
                  disabled={bulkLoading}
                  onClick={() => runBulkAction("waive_dues")}
                  className="px-2.5 py-1.5 bg-blue-600 hover:bg-blue-700 rounded-lg font-bold cursor-pointer disabled:opacity-50"
                >
                  Isentar Quotas
                </button>
                <div className="flex items-center gap-1">
                  <select
                    value={bulkCommittee}
                    onChange={(e) => setBulkCommittee(e.target.value)}
                    className="px-2 py-1.5 bg-slate-800 border border-slate-700 rounded-lg text-[11px] outline-none"
                  >
                    <option value="">Atribuir Comité...</option>
                    {committeeOptions.map(c => (
                      <option key={c} value={c}>{c}</option>
                    ))}
                  </select>
                  {bulkCommittee && (
                    <button
                      disabled={bulkLoading}
                      onClick={() => runBulkAction("assign_committee", bulkCommittee)}
                      className="px-2 py-1.5 bg-slate-700 hover:bg-slate-600 rounded-lg font-bold cursor-pointer"
                    >
                      OK
                    </button>
                  )}
                </div>
                <div className="flex items-center gap-1">
                  <select
                    value={bulkLevel}
                    onChange={(e) => setBulkLevel(e.target.value)}
                    className="px-2 py-1.5 bg-slate-800 border border-slate-700 rounded-lg text-[11px] outline-none"
                  >
                    <option value="Standard">Standard</option>
                    <option value="Silver">Silver</option>
                    <option value="Gold">Gold</option>
                    <option value="Platinum">Platinum</option>
                    <option value="Committee">Committee</option>
                  </select>
                  <button
                    disabled={bulkLoading}
                    onClick={() => runBulkAction("set_level", bulkLevel)}
                    className="px-2 py-1.5 bg-slate-700 hover:bg-slate-600 rounded-lg font-bold cursor-pointer"
                  >
                    Nível
                  </button>
                </div>
                <button
                  disabled={bulkLoading}
                  onClick={() => {
                    setConfirmState({
                      open: true,
                      title: "Eliminar Militantes Selecionados",
                      message: `Tem a certeza de que deseja eliminar permanentemente ${selectedIds.length} registo(s)? Esta ação não pode ser revertida.`,
                      confirmLabel: "Eliminar Todos",
                      variant: "danger",
                      onConfirm: async () => {
                        await runBulkAction("delete");
                        setConfirmState(prev => ({ ...prev, open: false }));
                      }
                    });
                  }}
                  className="px-2.5 py-1.5 bg-rose-600 hover:bg-rose-700 rounded-lg font-bold cursor-pointer disabled:opacity-50"
                >
                  Eliminar
                </button>
              </div>
            </div>
          )}

          {/* Members Grid Table */}
          <div className="overflow-x-auto rounded-xl border border-slate-200">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="bg-slate-50 text-slate-500 uppercase font-mono font-bold border-b border-slate-200 text-[10px]">
                  <th className="p-3 w-10">
                    <button
                      type="button"
                      onClick={toggleSelectAllFiltered}
                      className="text-slate-500 hover:text-slate-900 cursor-pointer"
                      title="Selecionar todos visíveis"
                    >
                      {allFilteredSelected ? <CheckSquare className="w-4 h-4 text-[#C8102E]" /> : <Square className="w-4 h-4" />}
                    </button>
                  </th>
                  <th className="p-3">Informação do Militante</th>
                  <th className="p-3">Comité / Localização</th>
                  <th className="p-3">Estrutura / Nível</th>
                  <th className="p-3">Quotas & Cartão</th>
                  <th className="p-3">Estado</th>
                  <th className="p-3 text-right">Controlo</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {filteredMembers.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="p-12 text-center">
                      <Users className="w-9 h-9 text-slate-300 mx-auto mb-2" />
                      <p className="font-semibold text-slate-700 text-sm">Nenhum militante encontrado</p>
                      <p className="text-xs text-slate-500 mt-1">
                        {members.length === 0
                          ? "A base de dados ainda não tem militantes registados. Clique em \"Novo Militante\" para adicionar."
                          : "Ajuste os filtros ou termo de pesquisa para ver resultados."}
                      </p>
                    </td>
                  </tr>
                ) : (
                  filteredMembers.map((m) => {
                    const isSelected = selectedIds.includes(m.id);
                    const rowCommittees = Array.from(new Set([...committeeOptions, m.committee].filter(Boolean)));
                    return (
                      <tr key={m.id} className={`hover:bg-slate-50/70 transition ${isSelected ? "bg-red-50/30" : ""}`}>
                        <td className="p-3">
                          <input
                            type="checkbox"
                            checked={isSelected}
                            onChange={() => toggleSelectOne(m.id)}
                            className="rounded border-slate-300 text-[#C8102E] focus:ring-[#C8102E] cursor-pointer"
                          />
                        </td>
                        <td className="p-3">
                          <div className="flex items-center gap-3">
                            <MemberAvatar photo={m.photo} name={m.fullName} />
                            <div className="min-w-0">
                              <div className="flex items-center gap-1.5">
                                <p className="font-semibold text-slate-900 text-xs truncate">{m.fullName}</p>
                                {m.role === "admin" && (
                                  <span className="text-[9px] px-1.5 py-0.5 bg-slate-900 text-white rounded font-mono font-bold">ADMIN</span>
                                )}
                              </div>
                              <p className="text-[10px] text-slate-500 font-mono mt-0.5">No: {m.membershipNo} • {m.idType || "BI"}: {m.nationalId || "N/D"}</p>
                              <p className="text-[10px] text-slate-400 truncate">{m.email}</p>
                            </div>
                          </div>
                        </td>
                        <td className="p-3">
                          <select
                            value={m.committee || ""}
                            onChange={(e) => onUpdateMember(m.id, { committee: e.target.value })}
                            className="px-2 py-1 bg-slate-50 border border-slate-200 rounded-lg text-[11px] font-medium text-slate-700 outline-none max-w-[200px]"
                          >
                            {rowCommittees.map(c => (
                              <option key={c} value={c}>{c}</option>
                            ))}
                          </select>
                          <p className="text-[10px] text-slate-400 font-mono mt-1">{m.province || "N/D"} • {m.municipality || "N/D"}</p>
                        </td>
                        <td className="p-3">
                          <span className="font-semibold text-[#D3122A] bg-red-50 px-2 py-0.5 rounded text-[10px] font-mono border border-red-100">
                            {m.membershipLevel}
                          </span>
                          <p className="text-[10px] text-slate-500 mt-1 font-mono">{m.organizationWing || "Militante"} • {m.category}</p>
                        </td>
                        <td className="p-3">
                          <div className="space-y-1">
                            <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[10px] font-semibold bg-slate-100 text-slate-700 font-mono">
                              <span className="w-1.5 h-1.5 bg-[#D3122A] rounded-full" />
                              {m.physicalCardStatus}
                            </span>
                            <div className="flex items-center gap-1.5">
                              <span className={`text-[10px] font-mono font-bold ${(Number(m.outstandingBalance) || 0) > 0 ? "text-rose-600" : "text-emerald-600"}`}>
                                Saldo: R{Number(m.outstandingBalance) || 0}
                              </span>
                              {(Number(m.outstandingBalance) || 0) > 0 && onWaiveDues && (
                                <button
                                  onClick={() => onWaiveDues(m.id)}
                                  className="text-[9px] px-1.5 py-0.5 bg-emerald-50 hover:bg-emerald-100 text-emerald-700 border border-emerald-200 rounded font-bold cursor-pointer"
                                  title="Isentar quotas em atraso"
                                >
                                  Isentar
                                </button>
                              )}
                            </div>
                          </div>
                        </td>
                        <td className="p-3">
                          <select
                            value={m.status}
                            onChange={(e) => onUpdateMember(m.id, { status: e.target.value as Member["status"] })}
                            className={`px-2 py-1 rounded-lg text-[10px] font-bold border outline-none cursor-pointer ${
                              m.status === "Active"
                                ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                                : m.status === "Suspended"
                                ? "bg-rose-50 text-rose-700 border-rose-200"
                                : m.status === "Pending Verification"
                                ? "bg-amber-50 text-amber-700 border-amber-200"
                                : "bg-slate-100 text-slate-600 border-slate-200"
                            }`}
                          >
                            <option value="Active">Ativo</option>
                            <option value="Pending Verification">Pendente</option>
                            <option value="Suspended">Suspenso</option>
                            <option value="Inactive">Inativo</option>
                          </select>
                        </td>
                        <td className="p-3 text-right">
                          <div className="flex items-center justify-end gap-1.5">
                            <button
                              onClick={() => openEditModal(m.id)}
                              className="px-2.5 py-1.5 bg-slate-900 hover:bg-slate-800 text-white rounded-lg text-[10px] font-bold transition inline-flex items-center gap-1 cursor-pointer"
                              title="Editar perfil completo, quotas, cartão e palavra-passe"
                            >
                              <Edit3 className="w-3 h-3" />
                              Gerir
                            </button>
                            <button
                              onClick={() => {
                                setConfirmState({
                                  open: true,
                                  title: "Eliminar Registo de Militante",
                                  message: `Tem a certeza de que deseja eliminar permanentemente o registo de ${m.fullName} (${m.membershipNo})?`,
                                  confirmLabel: "Eliminar",
                                  variant: "danger",
                                  onConfirm: async () => {
                                    await onDeleteMember(m.id);
                                    setSelectedIds(prev => prev.filter(id => id !== m.id));
                                    setConfirmState(prev => ({ ...prev, open: false }));
                                  }
                                });
                              }}
                              className="text-rose-500 hover:text-rose-700 transition p-1.5 bg-rose-50 hover:bg-rose-100 rounded-lg cursor-pointer"
                              title="Eliminar permanentemente"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {activeSubTab === "registration" && (
        <div className="bg-white rounded-xl border border-slate-200 shadow-sm p-6 space-y-4">
          <div>
            <h3 className="font-display font-semibold text-slate-800 text-sm">Candidaturas Pendentes de Verificação</h3>
            <p className="text-xs text-slate-500 mt-1">Analise os novos militantes registados, edite os dados se necessário e autorize a emissão de cartões.</p>
          </div>

          <div className="space-y-4">
            {pendingRegistrations.length > 0 ? (
              pendingRegistrations.map((m) => (
                <div key={m.id} className="p-5 rounded-xl border border-slate-200 bg-slate-50/50 flex flex-col md:flex-row items-start md:items-center justify-between gap-6">
                  <div className="flex items-center gap-3">
                    <MemberAvatar photo={m.photo} name={m.fullName} size="lg" />
                    <div>
                      <h4 className="font-display font-bold text-slate-800 text-sm">{m.fullName}</h4>
                      <p className="text-[10px] text-slate-500 font-mono mt-0.5">E-mail: {m.email} • Tel: {m.mobile || "N/D"}</p>
                      <div className="flex flex-wrap gap-2 mt-2">
                        <span className="text-[9px] bg-red-50 text-[#D3122A] font-bold px-2 py-0.5 rounded-md font-mono border border-red-100">
                          {m.idType || "BI"}: {m.nationalId || "N/D"}
                        </span>
                        <span className="text-[9px] bg-slate-200 text-slate-700 font-bold px-2 py-0.5 rounded-md font-mono">
                          Nasc: {m.dob || "N/D"} • {m.gender}
                        </span>
                        <span className="text-[9px] bg-slate-200 text-slate-700 font-bold px-2 py-0.5 rounded-md font-mono">
                          {m.committee} ({m.province})
                        </span>
                      </div>
                    </div>
                  </div>

                  <div className="flex flex-wrap gap-2 w-full md:w-auto text-xs font-semibold shrink-0">
                    <button
                      onClick={() => openEditModal(m.id)}
                      className="px-3 py-2 bg-white border border-slate-200 hover:bg-slate-100 text-slate-700 rounded-xl transition cursor-pointer"
                    >
                      Rever Ficha
                    </button>
                    <button
                      onClick={() => onUpdateMember(m.id, { status: "Active", physicalCardStatus: "Approved" })}
                      className="px-4 py-2 bg-emerald-600 hover:bg-emerald-700 text-white rounded-xl transition shadow cursor-pointer"
                    >
                      Verificar e Aprovar
                    </button>
                    <button
                      onClick={() => onUpdateMember(m.id, { status: "Suspended" })}
                      className="px-4 py-2 bg-slate-100 hover:bg-rose-50 hover:text-rose-600 text-slate-600 rounded-xl transition cursor-pointer"
                    >
                      Rejeitar Pedido
                    </button>
                  </div>
                </div>
              ))
            ) : (
              <div className="text-center py-16 bg-slate-50 border border-dashed border-slate-200 rounded-xl">
                <CheckCircle className="w-10 h-10 text-emerald-500 mx-auto mb-2" />
                <p className="font-semibold text-slate-800 text-sm">Fila de Aprovações Vazia</p>
                <p className="text-xs text-slate-500">Todas as candidaturas de militantes foram devidamente verificadas e aprovadas.</p>
              </div>
            )}
          </div>
        </div>
      )}

      {activeSubTab === "hierarchy" && (
        <div className="bg-white rounded-xl border border-slate-200 shadow-sm p-6 space-y-6">
          <div>
            <h3 className="font-display font-semibold text-slate-800 text-sm">Estrutura Orgânica e Geográfica</h3>
            <p className="text-xs text-slate-500 mt-1">Hierarquia gerada em tempo real a partir dos registos ativos de militantes por província, município e comité.</p>
          </div>

          {Object.keys(geoHierarchy).length === 0 ? (
            <div className="text-center py-14 bg-slate-50 border border-dashed border-slate-200 rounded-xl">
              <Compass className="w-10 h-10 text-slate-300 mx-auto mb-2" />
              <p className="font-semibold text-slate-800 text-sm">Sem Estruturas Registadas</p>
              <p className="text-xs text-slate-500 mt-1">A árvore geográfica é preenchida automaticamente à medida que os militantes são registados.</p>
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
              <div className="border border-slate-200 rounded-xl p-4 bg-slate-50/50">
                <h4 className="text-[10px] font-mono uppercase tracking-wider text-slate-400 font-bold mb-3 border-b border-slate-200 pb-2">Províncias / Regiões</h4>
                <div className="space-y-1.5">
                  {Object.keys(geoHierarchy).sort().map((prov) => {
                    const provCount = members.filter(m => (m.province || "Não Especificada") === prov).length;
                    return (
                      <button
                        key={prov}
                        onClick={() => {
                          setSelectedProvince(prov);
                          setSelectedMuni(Object.keys(geoHierarchy[prov])[0] || "");
                        }}
                        className={`w-full text-left p-3 rounded-xl text-xs font-semibold flex items-center justify-between transition cursor-pointer ${
                          activeProvince === prov
                            ? "bg-slate-900 text-white shadow-sm"
                            : "bg-white hover:bg-slate-100 text-slate-700"
                        }`}
                      >
                        <span className="truncate">{prov}</span>
                        <span className="flex items-center gap-1 shrink-0 font-mono text-[10px] opacity-80">
                          {provCount}
                          <ChevronRight className="w-3.5 h-3.5" />
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="border border-slate-200 rounded-xl p-4 bg-slate-50/50">
                <h4 className="text-[10px] font-mono uppercase tracking-wider text-slate-400 font-bold mb-3 border-b border-slate-200 pb-2">
                  Municípios ({activeProvince})
                </h4>
                <div className="space-y-1.5">
                  {Object.keys(geoHierarchy[activeProvince] || {}).sort().map((muni) => {
                    const muniCount = Object.values(geoHierarchy[activeProvince]?.[muni] || {}).reduce((a, b) => a + b, 0);
                    return (
                      <button
                        key={muni}
                        onClick={() => setSelectedMuni(muni)}
                        className={`w-full text-left p-3 rounded-xl text-xs font-semibold flex items-center justify-between transition cursor-pointer ${
                          activeMuni === muni
                            ? "bg-[#C8102E] text-white shadow-sm"
                            : "bg-white hover:bg-slate-100 text-slate-700"
                        }`}
                      >
                        <span className="truncate">{muni}</span>
                        <span className="flex items-center gap-1 shrink-0 font-mono text-[10px] opacity-80">
                          {muniCount}
                          <ChevronRight className="w-3.5 h-3.5" />
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="border border-slate-200 rounded-xl p-4 bg-slate-50/50">
                <h4 className="text-[10px] font-mono uppercase tracking-wider text-slate-400 font-bold mb-3 border-b border-slate-200 pb-2">
                  Comités Locais ({activeMuni})
                </h4>
                <div className="space-y-1.5">
                  {Object.entries(geoHierarchy[activeProvince]?.[activeMuni] || {}).map(([branch, count]) => (
                    <div
                      key={branch}
                      className="p-3 bg-white border border-slate-200 rounded-xl text-xs text-slate-700 flex justify-between items-center gap-2"
                    >
                      <span className="font-semibold truncate">{branch}</span>
                      <span className="px-2 py-0.5 bg-slate-100 rounded font-mono font-bold text-[10px] text-slate-600 shrink-0">
                        {count} Militante{count === 1 ? "" : "s"}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {activeSubTab === "tickets" && (
        <div className="bg-white rounded-xl border border-slate-200 shadow-sm p-6 space-y-6">
          <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4 pb-4 border-b border-slate-100">
            <div>
              <h3 className="font-display font-extrabold text-slate-900 text-sm">Gabinete Central de Apoio & Tickets</h3>
              <p className="text-xs text-slate-500 mt-0.5">Atendimento e resolução de pedidos, emissão de cartões e esclarecimentos de militantes.</p>
            </div>

            <div className="flex items-center gap-2">
              <span className="px-3 py-1 bg-rose-50 text-[#C8102E] border border-rose-200 rounded-lg text-xs font-bold font-mono">
                {openTicketsCount} Pendentes
              </span>
              <span className="px-3 py-1 bg-slate-100 text-slate-700 rounded-lg text-xs font-bold font-mono">
                Total: {tickets.length}
              </span>
            </div>
          </div>

          <div className="flex flex-col md:flex-row gap-4 justify-between items-center">
            <div className="relative flex-1 w-full max-w-md">
              <Search className="w-4 h-4 absolute left-3.5 top-3 text-slate-400" />
              <input
                type="text"
                placeholder="Pesquisar por ID do ticket, nome ou descrição..."
                value={ticketSearch}
                onChange={(e) => setTicketSearch(e.target.value)}
                className="w-full pl-10 pr-4 py-2.5 bg-slate-50 border border-slate-200 rounded-xl text-xs focus:ring-1 focus:ring-[#D3122A] outline-none"
              />
            </div>

            <div className="flex flex-wrap gap-2 text-xs w-full md:w-auto">
              {(["All", "Open", "In Progress", "Resolved", "Closed"] as const).map((st) => (
                <button
                  key={st}
                  onClick={() => setTicketStatusFilter(st)}
                  className={`px-3 py-1.5 rounded-lg font-bold transition text-xs cursor-pointer ${
                    ticketStatusFilter === st
                      ? "bg-slate-900 text-white"
                      : "bg-slate-100 text-slate-600 hover:bg-slate-200"
                  }`}
                >
                  {st === "All" ? "Todos" : st === "Open" ? "Abertos" : st === "In Progress" ? "Em Análise" : st === "Resolved" ? "Resolvidos" : "Fechados"}
                </button>
              ))}
            </div>
          </div>

          {(() => {
            const q = ticketSearch.toLowerCase();
            const filteredTickets = tickets.filter(t => {
              const matchesFilter = ticketStatusFilter === "All" || t.status === ticketStatusFilter;
              const matchesQuery = !q ||
                t.id.toLowerCase().includes(q) ||
                t.description.toLowerCase().includes(q) ||
                t.type.toLowerCase().includes(q) ||
                (members.find(m => m.id === t.memberId)?.fullName.toLowerCase().includes(q) ?? false);
              return matchesFilter && matchesQuery;
            });

            const currentTicket = filteredTickets.find(t => t.id === selectedTicketId) || filteredTickets[0];
            const currentMember = currentTicket ? members.find(m => m.id === currentTicket.memberId) : null;

            if (filteredTickets.length === 0) {
              return (
                <div className="text-center py-16 bg-slate-50 border border-dashed border-slate-200 rounded-2xl">
                  <HelpCircle className="w-10 h-10 text-slate-300 mx-auto mb-2" />
                  <p className="font-semibold text-slate-800 text-sm">Nenhum Pedido Encontrado</p>
                  <p className="text-xs text-slate-500">Não existem tickets de apoio no critério selecionado.</p>
                </div>
              );
            }

            return (
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
                <div className="lg:col-span-5 space-y-3 max-h-[620px] overflow-y-auto pr-1">
                  {filteredTickets.map((t) => {
                    const m = members.find(mem => mem.id === t.memberId);
                    const isSelected = currentTicket?.id === t.id;
                    return (
                      <div
                        key={t.id}
                        onClick={() => setSelectedTicketId(t.id)}
                        className={`p-4 rounded-xl border text-xs cursor-pointer transition ${
                          isSelected
                            ? "border-[#D3122A] bg-red-50/20 shadow-xs"
                            : "border-slate-200 hover:border-slate-300 bg-white"
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2 mb-2">
                          <span className="font-mono font-bold text-[#D3122A]">{t.id}</span>
                          <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                            t.status === "Open" ? "bg-amber-100 text-amber-800"
                              : t.status === "In Progress" ? "bg-blue-100 text-blue-800"
                              : t.status === "Resolved" ? "bg-emerald-100 text-emerald-800"
                              : "bg-slate-100 text-slate-600"
                          }`}>
                            {t.status === "Open" ? "Aberto" : t.status === "In Progress" ? "Em Análise" : t.status === "Resolved" ? "Resolvido" : "Fechado"}
                          </span>
                        </div>

                        <div className="flex items-center gap-2 mb-1.5">
                          <MemberAvatar photo={m?.photo} name={m?.fullName} size="sm" />
                          <p className="font-bold text-slate-800 truncate">{m?.fullName || "Militante"}</p>
                          <span className="text-[10px] text-slate-400 font-mono">({m?.membershipNo || t.memberId})</span>
                        </div>

                        <p className="text-slate-600 line-clamp-2 text-[11px] mb-2">{t.description}</p>

                        <div className="flex items-center justify-between text-[10px] text-slate-400 font-mono">
                          <span>{t.type}</span>
                          <span>{new Date(t.createdAt).toLocaleDateString("pt-PT")}</span>
                        </div>
                      </div>
                    );
                  })}
                </div>

                {currentTicket && (
                  <div className="lg:col-span-7 bg-slate-50 border border-slate-200 rounded-xl p-5 space-y-5">
                    <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-3 pb-4 border-b border-slate-200">
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="font-mono font-extrabold text-[#D3122A] text-sm">{currentTicket.id}</span>
                          <span className="px-2 py-0.5 bg-slate-200 text-slate-700 text-[10px] font-bold rounded">{currentTicket.type}</span>
                        </div>
                        <p className="text-[11px] text-slate-400 mt-0.5">Criado a {new Date(currentTicket.createdAt).toLocaleString("pt-PT")}</p>
                      </div>

                      {onUpdateTicketStatus && (
                        <div className="flex flex-wrap items-center gap-1.5">
                          {(["In Progress", "Resolved", "Closed"] as const).map(st => (
                            <button
                              key={st}
                              onClick={() => onUpdateTicketStatus(currentTicket.id, st)}
                              className={`px-2.5 py-1 text-[10px] font-bold rounded-lg transition cursor-pointer ${
                                currentTicket.status === st
                                  ? st === "Resolved" ? "bg-emerald-600 text-white" : st === "In Progress" ? "bg-blue-600 text-white" : "bg-slate-800 text-white"
                                  : "bg-white border border-slate-200 text-slate-700 hover:bg-slate-100"
                              }`}
                            >
                              {st === "In Progress" ? "Em Análise" : st === "Resolved" ? "Resolvido" : "Fechar"}
                            </button>
                          ))}
                        </div>
                      )}
                    </div>

                    {currentMember && (
                      <div className="p-3.5 bg-white border border-slate-200 rounded-xl flex items-center justify-between gap-4">
                        <div className="flex items-center gap-3">
                          <MemberAvatar photo={currentMember.photo} name={currentMember.fullName} />
                          <div>
                            <p className="text-xs font-bold text-slate-800">{currentMember.fullName}</p>
                            <p className="text-[10px] text-slate-500 font-mono">{currentMember.membershipNo} • {currentMember.province}</p>
                          </div>
                        </div>
                        <button
                          onClick={() => openEditModal(currentMember.id)}
                          className="px-3 py-1.5 bg-slate-100 hover:bg-slate-200 text-slate-700 rounded-lg text-[10px] font-bold cursor-pointer"
                        >
                          Abrir Ficha
                        </button>
                      </div>
                    )}

                    <div className="bg-white p-4 rounded-xl border border-slate-200 space-y-1">
                      <p className="text-[10px] uppercase font-mono font-bold text-slate-400">Descrição do Pedido:</p>
                      <p className="text-xs text-slate-800 leading-relaxed whitespace-pre-wrap">{currentTicket.description}</p>
                    </div>

                    <div className="space-y-3">
                      <p className="text-[10px] uppercase font-mono font-bold text-slate-400">Histórico de Mensagens & Respostas:</p>
                      <div className="space-y-2.5 max-h-[220px] overflow-y-auto pr-1">
                        {currentTicket.replies && currentTicket.replies.length > 0 ? (
                          currentTicket.replies.map((r, i) => (
                            <div
                              key={i}
                              className={`p-3 rounded-xl text-xs space-y-1 ${
                                r.sender === "officer"
                                  ? "bg-red-50/70 border border-red-100 text-slate-800 ml-4"
                                  : "bg-white border border-slate-200 text-slate-800 mr-4"
                              }`}
                            >
                              <div className="flex items-center justify-between gap-2">
                                <span className={`text-[10px] font-bold ${r.sender === "officer" ? "text-[#C8102E]" : "text-slate-700"}`}>
                                  {r.sender === "officer" ? "Oficial Central HQ" : r.senderName}
                                </span>
                                <span className="text-[9px] text-slate-400 font-mono">
                                  {new Date(r.timestamp).toLocaleTimeString("pt-PT")}
                                </span>
                              </div>
                              <p className="text-slate-700 text-[11px] leading-relaxed">{r.text}</p>
                            </div>
                          ))
                        ) : (
                          <p className="text-[11px] text-slate-400 italic">Ainda não foram registadas respostas neste ticket.</p>
                        )}
                      </div>
                    </div>

                    {onReplyTicket && (
                      <div className="space-y-2 pt-2 border-t border-slate-200">
                        <textarea
                          placeholder="Escrever resposta oficial do Comando Central ao camarada..."
                          value={officerReplyText}
                          onChange={(e) => setOfficerReplyText(e.target.value)}
                          rows={3}
                          className="w-full p-3 bg-white border border-slate-200 rounded-xl text-xs focus:ring-1 focus:ring-[#D3122A] outline-none"
                        />
                        <div className="flex justify-end">
                          <button
                            onClick={() => {
                              if (!officerReplyText.trim()) return;
                              onReplyTicket(currentTicket.id, officerReplyText.trim());
                              setOfficerReplyText("");
                            }}
                            disabled={!officerReplyText.trim()}
                            className="px-4 py-2 bg-[#C8102E] hover:bg-[#a60c24] disabled:opacity-50 text-white rounded-xl text-xs font-bold transition flex items-center gap-1.5 cursor-pointer shadow-xs"
                          >
                            <Send className="w-3.5 h-3.5" />
                            Enviar Resposta Oficial
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })()}
        </div>
      )}

      {activeSubTab === "notifications" && (
        <div className="bg-white rounded-xl border border-slate-200 shadow-sm p-6 space-y-6">
          <div className="flex justify-between items-center flex-wrap gap-4">
            <div>
              <h3 className="font-display font-semibold text-slate-800 text-sm">Notificações e Registos de Eventos</h3>
              <p className="text-xs text-slate-500 mt-1">Acompanhe as inscrições, confirmações e cancelamentos de militantes em tempo real.</p>
            </div>
            <div className="flex items-center gap-2">
              {notifications.length > 0 && (
                <span className="px-3 py-1 bg-amber-50 text-amber-700 text-xs font-bold rounded-lg border border-amber-100 font-mono">
                  {unreadNotifCount} Por Ler
                </span>
              )}
              {notifications.length > 0 && onClearAllNotifications && (
                <button
                  onClick={() => {
                    setConfirmState({
                      open: true,
                      title: "Limpar Notificações",
                      message: "Deseja remover todas as notificações atuais do painel administrativo?",
                      confirmLabel: "Limpar Todas",
                      variant: "warning",
                      onConfirm: async () => {
                        await onClearAllNotifications();
                        setConfirmState(prev => ({ ...prev, open: false }));
                      }
                    });
                  }}
                  className="px-3 py-1.5 bg-slate-100 hover:bg-slate-200 text-slate-700 text-xs font-bold rounded-lg transition cursor-pointer"
                >
                  Limpar Todas
                </button>
              )}
            </div>
          </div>

          <div className="space-y-4">
            {notifications.length > 0 ? (
              notifications.map((notif) => (
                <div
                  key={notif.id}
                  className={`p-5 rounded-2xl border transition-all ${
                    notif.read ? "border-slate-200 bg-slate-50/40" : "border-red-100 bg-red-50/15 shadow-xs"
                  }`}
                >
                  <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
                    <div className="flex items-start gap-3">
                      <div className="p-2.5 rounded-xl shrink-0 bg-red-50 text-[#C8102E]">
                        <Bell className="w-5 h-5" />
                      </div>
                      <div className="space-y-1">
                        <span className="text-[9px] uppercase font-mono font-bold px-2 py-0.5 rounded bg-slate-100 text-slate-700">
                          {notif.type === "event_registration" ? "Inscrição"
                            : notif.type === "event_cancellation" ? "Cancelamento"
                            : notif.type === "support_ticket" ? "Ticket de Apoio"
                            : notif.type === "support_reply" ? "Resposta ao Ticket"
                            : notif.type === "member_payment" ? "Pagamento Quotas"
                            : "Sistema"}
                        </span>
                        <p className="font-display font-bold text-slate-800 text-xs leading-relaxed">{notif.message}</p>
                        <p className="text-[10px] text-slate-400 font-mono">{new Date(notif.timestamp).toLocaleString("pt-PT")}</p>
                      </div>
                    </div>

                    {!notif.read && onMarkNotificationAsRead && (
                      <button
                        onClick={() => onMarkNotificationAsRead(notif.id)}
                        className="px-4 py-2 bg-slate-800 hover:bg-black text-white rounded-xl text-[10px] font-bold transition flex items-center gap-1 cursor-pointer shrink-0"
                      >
                        <Check className="w-3.5 h-3.5" />
                        Marcar como lido
                      </button>
                    )}
                  </div>
                </div>
              ))
            ) : (
              <div className="text-center py-16 bg-slate-50 border border-dashed border-slate-200 rounded-2xl">
                <Bell className="w-10 h-10 text-slate-300 mx-auto mb-2" />
                <p className="font-semibold text-slate-800 text-sm">Sem Novas Notificações</p>
                <p className="text-xs text-slate-500">Não há registos de eventos ou atividades recentes por ler.</p>
              </div>
            )}
          </div>
        </div>
      )}

      {activeSubTab === "audit" && (
        <div className="bg-white rounded-xl border border-slate-200 shadow-sm p-6 space-y-4">
          <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4 pb-3 border-b border-slate-100">
            <div>
              <h3 className="font-display font-extrabold text-slate-900 text-sm">Registos de Auditoria e Segurança</h3>
              <p className="text-xs text-slate-500 mt-0.5">Livro de registo com todas as atualizações administrativas, emissões de cartões e alterações de sistema.</p>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={exportAuditLogsCSV}
                className="px-3 py-2 bg-slate-100 hover:bg-slate-200 text-slate-800 rounded-xl text-xs font-bold transition flex items-center gap-1.5 cursor-pointer border border-slate-200"
              >
                <Download className="w-3.5 h-3.5 text-slate-600" />
                Exportar Logs CSV
              </button>
              <button
                onClick={exportAuditLogsPDF}
                className="px-3 py-2 bg-[#C8102E] hover:bg-[#a60c24] text-white rounded-xl text-xs font-bold transition flex items-center gap-1.5 cursor-pointer"
              >
                <Printer className="w-3.5 h-3.5 text-white" />
                Relatório PDF
              </button>
            </div>
          </div>

          <div className="space-y-3 max-h-[500px] overflow-y-auto pr-1">
            {auditLogs.length === 0 ? (
              <div className="text-center py-12 bg-slate-50 border border-dashed border-slate-200 rounded-xl text-xs text-slate-500">
                Sem registos de auditoria disponíveis.
              </div>
            ) : (
              auditLogs.map((log) => (
                <div key={log.id} className="p-3.5 rounded-xl border border-slate-200 bg-slate-50/40 text-xs flex flex-col md:flex-row md:items-center justify-between gap-4">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="font-bold text-slate-800">{log.action}</span>
                      <span className="px-2 py-0.5 bg-blue-50 text-blue-700 text-[9px] font-mono rounded">{log.role}</span>
                    </div>
                    <p className="text-slate-600">{log.details}</p>
                  </div>
                  <div className="text-right shrink-0 text-[10px] text-slate-400 font-mono space-y-0.5">
                    <p>{new Date(log.timestamp).toLocaleString("pt-PT")}</p>
                    <p>Utilizador: {log.user} • IP: {log.ip}</p>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* Full Super Admin Member Create / Edit Modal */}
      <AdminMemberModal
        open={modalOpen}
        mode={modalMode}
        member={editingMember}
        courses={courses}
        events={events}
        existingCommittees={committeeOptions}
        onClose={() => setModalOpen(false)}
        onSave={handleModalSave}
        onWaiveDues={onWaiveDues}
        onResetPassword={onResetMemberPassword}
      />

      {/* Reusable In-App Confirmation Modal */}
      <ConfirmModal
        open={confirmState.open}
        title={confirmState.title}
        message={confirmState.message}
        confirmLabel={confirmState.confirmLabel}
        variant={confirmState.variant}
        onConfirm={confirmState.onConfirm}
        onCancel={() => setConfirmState(prev => ({ ...prev, open: false }))}
      />
    </div>
  );
}
