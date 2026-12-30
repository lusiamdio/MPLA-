import React, { useState, useEffect } from "react";
import { 
  Member, Announcement, PartyEvent, LearningCourse, 
  SupportTicket, ChatChannel, SystemAuditLog, InventoryStats,
  AdminNotification, PaymentLog
} from "./types";

// Import custom components
import DigitalCard from "./components/DigitalCard";
import MemberDashboard from "./components/MemberDashboard";
import MemberProfile from "./components/MemberProfile";
import MemberTickets from "./components/MemberTickets";
import MemberEvents from "./components/MemberEvents";
import AdminDashboard from "./components/AdminDashboard";
import AdminCardCentre from "./components/AdminCardCentre";
import AdminAICentre from "./components/AdminAICentre";
import AdminExecutiveCentre from "./components/AdminExecutiveCentre";
import AdminIntegrationCentre from "./components/AdminIntegrationCentre";
import AdminPaymentManagement from "./components/AdminPaymentManagement";
import AdminSystemCentre from "./components/AdminSystemCentre";
import AdminWebsiteCMS, { WebsiteCMSConfig, LeadershipMember, MapProvinceStat } from "./components/AdminWebsiteCMS";
import AuthPortal from "./components/AuthPortal";
import MemberPortalViews from "./components/MemberPortalViews";
import PublicWebsite from "./components/PublicWebsite";
import CardVerificationScanner from "./components/CardVerificationScanner";
import { LOCAL_MPLA_PARTY_LOGO } from "./images";
import { apiFetch, authHeaders, setAuthToken } from "./utils/safeFetch";
import { showToast } from "./lib/notifications";
import { getInitials } from "./utils/htmlEscape";

import { 
  Award, ShieldCheck, User, Sparkles, LogOut, CheckCircle2, 
  ChevronRight, Calendar, Compass, Layers, Bot, MessageSquare,
  BarChart3, Network, Settings, CreditCard, FileText, DollarSign, 
  Newspaper, Users, MapPin, HelpCircle, Phone, LifeBuoy, Globe,
  Target, Gift, QrCode
} from "lucide-react";

export default function App() {
  // Authentication states
  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [userRole, setUserRole] = useState<"member" | "admin" | null>(null);
  const [activeView, setActiveView] = useState<"website" | "auth">("website");
  const [authInitialMode, setAuthInitialMode] = useState<"signin" | "signup">("signin");
  const [isScannerOpen, setIsScannerOpen] = useState(false);
  const [previewPublicSite, setPreviewPublicSite] = useState(false);

  // Global Role / Portal Selection
  const [currentPortal, setCurrentPortal] = useState<"member" | "admin">("member");

  // Member Portal active tab
  const [memberTab, setMemberTab] = useState<string>("dashboard");
  // Admin Portal active tab
  const [adminTab, setAdminTab] = useState<"dashboard" | "cms" | "finance" | "cards" | "ai" | "executive" | "integrations" | "system">("dashboard");

  // CMS & Public Site Management States
  const [websiteConfig, setWebsiteConfig] = useState<WebsiteCMSConfig>({
    heroTitlePT: "Comité do MPLA CAPE",
    heroTitleEN: "MPLA CAPE Committee",
    heroSubtitlePT: "Compromisso com o Povo, Confiança no Futuro ao Serviço da Comunidade Angolana no MPLA CAPE",
    heroSubtitleEN: "Commitment to the People, Confidence in the Future in Service of the Angolan Community at MPLA CAPE",
    tickerTextPT: "• Recenseamento de Militantes no MPLA CAPE (Cidade do Cabo, África do Sul e regiões conexas) • Emissão de Cartão Digital de Militante com QR Code e Chip NFC • Apoio Consular e Integração Social •",
    tickerTextEN: "• Member Census at MPLA CAPE (Cape Town, South Africa and surrounding regions) • Digital Membership Card Issuance • Consular Support & Social Integration •",
    emergencyAlertPT: "AVISO URGENTE: Atendimento Presencial e Digital para Atualização de Dados de Militantes no Comité do MPLA CAPE de Segunda a Sexta das 09h às 16h.",
    emergencyAlertEN: "URGENT NOTICE: In-Person & Digital Member Registry Updates at MPLA CAPE Committee Offices Mon-Fri 09:00 - 16:00.",
    emergencyActive: true,
    contactEmail: "contacto@mplacape.ao",
    contactPhone: "+244 923 000 000 / +27 21 444 8899",
    officeAddress: "Sede Central do MPLA CAPE",
    heroImageUrl: "https://cdn.dailymaverick.co.za/dailymaverick/wp-content/uploads/2022/01/000_9D84GG-1.jpg"
  });
  const [leadership, setLeadership] = useState<LeadershipMember[]>([]);
  const [mapStats, setMapStats] = useState<Record<string, MapProvinceStat>>({});

  // Active authenticated member state (populated on login / session restore)
  const [member, setMember] = useState<Member>({
    id: "",
    membershipNo: "",
    fullName: "",
    nationalId: "",
    mobile: "",
    email: "",
    dob: "",
    gender: "Other",
    maritalStatus: "Single",
    emergencyContact: {
      name: "",
      phone: ""
    },
    occupation: "",
    employer: "",
    education: "",
    province: "",
    municipality: "",
    committee: "",
    category: "General",
    membershipLevel: "Standard",
    leadershipRoles: [],
    registrationDate: "",
    photo: "",
    status: "Pending Verification",
    outstandingBalance: 0,
    paymentHistory: [],
    completedCourses: [],
    physicalCardStatus: "Submitted",
    physicalCardEstDate: "",
    registeredEvents: [],
    votedPolls: {},
    bio: "",
    skills: [],
    interests: [],
    socialLinks: {},
    visibilitySettings: {
      bio: "public",
      skills: "public",
      interests: "members",
      socialLinks: "public",
      email: "members",
      mobile: "private",
      occupation: "public"
    }
  });

  const [members, setMembers] = useState<Member[]>([]);
  const [announcements, setAnnouncements] = useState<Announcement[]>([]);
  const [events, setEvents] = useState<PartyEvent[]>([]);
  const [courses, setCourses] = useState<LearningCourse[]>([]);
  const [polls, setPolls] = useState<any[]>([]);
  const [tickets, setTickets] = useState<SupportTicket[]>([]);
  const [chatChannels, setChatChannels] = useState<ChatChannel[]>([]);
  const [auditLogs, setAuditLogs] = useState<SystemAuditLog[]>([]);
  const [adminNotifications, setAdminNotifications] = useState<AdminNotification[]>([]);
  const [payments, setPayments] = useState<PaymentLog[]>([]);
  const [previewMemberId, setPreviewMemberId] = useState<string>("");
  const [inventory, setInventory] = useState<InventoryStats>({
    blankCards: 0,
    printersStatus: 'Offline',
    inkPercent: 0,
    ribbonPercent: 0,
    packagingEnvelopes: 0,
    holograms: 0
  });

  // Safe JSON response parser guarding against HTML fallbacks and syntax errors
  const safeParse = async <T,>(res: Response, fallback: T): Promise<T> => {
    try {
      if (!res.ok) return fallback;
      const contentType = res.headers.get("content-type");
      if (!contentType || !contentType.includes("application/json")) {
        return fallback;
      }
      const text = await res.text();
      if (!text || text.trim().startsWith("<")) {
        return fallback;
      }
      return JSON.parse(text) as T;
    } catch {
      return fallback;
    }
  };

  // Fetch initial database state from Node/Express server backend
  const fetchAllData = async () => {
    try {
      const reqHeaders = authHeaders({ "Accept": "application/json" });
      const chatFetchPromise = member?.id && isAuthenticated
        ? apiFetch(`/api/chats/${member.id}`, { headers: reqHeaders })
        : Promise.resolve(new Response(JSON.stringify([]), { headers: { "Content-Type": "application/json" } }));

      const [
        resM, resA, resE, resC, resP, resT, resCh, resL, resI, resN,
        resW, resLdr, resMap, resPay
      ] = await Promise.all([
        apiFetch("/api/members", { headers: reqHeaders }),
        apiFetch("/api/announcements", { headers: reqHeaders }),
        apiFetch("/api/events", { headers: reqHeaders }),
        apiFetch("/api/courses", { headers: reqHeaders }),
        apiFetch("/api/polls", { headers: reqHeaders }),
        apiFetch("/api/tickets", { headers: reqHeaders }),
        chatFetchPromise,
        apiFetch("/api/audit-logs", { headers: reqHeaders }),
        apiFetch("/api/inventory", { headers: reqHeaders }),
        apiFetch("/api/admin/notifications", { headers: reqHeaders }),
        apiFetch("/api/admin/website-config", { headers: reqHeaders }),
        apiFetch("/api/admin/leadership", { headers: reqHeaders }),
        apiFetch("/api/admin/map-stats", { headers: reqHeaders }),
        isAuthenticated ? apiFetch("/api/payments", { headers: reqHeaders }) : Promise.resolve(new Response("[]", { headers: { "Content-Type": "application/json" } }))
      ]);

      const dataM = await safeParse<Member[]>(resM, []);
      const dataA = await safeParse<Announcement[]>(resA, []);
      const dataE = await safeParse<PartyEvent[]>(resE, []);
      const dataC = await safeParse<LearningCourse[]>(resC, []);
      const dataP = await safeParse<any[]>(resP, []);
      const dataT = await safeParse<SupportTicket[]>(resT, []);
      const dataCh = await safeParse<ChatChannel[]>(resCh, []);
      const dataL = await safeParse<SystemAuditLog[]>(resL, []);
      const dataI = await safeParse<InventoryStats | null>(resI, null);
      const dataN = await safeParse<AdminNotification[]>(resN, []);
      const dataW = await safeParse<WebsiteCMSConfig | null>(resW, null);
      const dataLdr = await safeParse<LeadershipMember[] | null>(resLdr, null);
      const dataMap = await safeParse<Record<string, MapProvinceStat> | null>(resMap, null);
      const dataPay = await safeParse<PaymentLog[]>(resPay, []);

      if (dataW) setWebsiteConfig(dataW);
      if (dataLdr && Array.isArray(dataLdr)) setLeadership(dataLdr);
      if (dataMap && typeof dataMap === "object") setMapStats(dataMap);

      if (resM.ok && Array.isArray(dataM)) {
        setMembers(dataM);
        if (member?.id) {
          const active = dataM.find((m: any) => m.id === member.id || m.email === member.email);
          if (active) {
            setMember(active);
          }
        }
      }
      if (Array.isArray(dataA)) setAnnouncements(dataA);
      if (Array.isArray(dataE)) setEvents(dataE);
      if (Array.isArray(dataC)) setCourses(dataC);
      if (Array.isArray(dataP)) setPolls(dataP);
      if (resT.ok && Array.isArray(dataT)) setTickets(dataT);
      if (resCh.ok && Array.isArray(dataCh)) setChatChannels(dataCh);
      if (resL.ok && Array.isArray(dataL)) setAuditLogs(dataL);
      if (resN.ok && Array.isArray(dataN)) setAdminNotifications(dataN);
      if (resPay.ok && Array.isArray(dataPay)) setPayments(dataPay);
      if (dataI && typeof dataI === "object" && !(dataI as any).error) setInventory(dataI);
    } catch (e) {
      console.warn("Notice: Syncing database state: ", e);
    }
  };

  // CMS Handlers
  const handleUpdateWebsiteConfig = async (newConfig: Partial<WebsiteCMSConfig>) => {
    try {
      const res = await apiFetch("/api/admin/website-config", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(newConfig)
      });
      if (res.ok) fetchAllData();
    } catch (e) {
      console.error(e);
    }
  };

  const handleCreateAnnouncement = async (ann: Omit<Announcement, "id" | "date">) => {
    try {
      const res = await apiFetch("/api/announcements", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(ann)
      });
      if (res.ok) fetchAllData();
    } catch (e) {
      console.error(e);
    }
  };

  const handleUpdateAnnouncement = async (id: string, ann: Partial<Announcement>) => {
    try {
      const res = await apiFetch(`/api/announcements/${id}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(ann)
      });
      if (res.ok) fetchAllData();
    } catch (e) {
      console.error(e);
    }
  };

  const handleDeleteAnnouncement = async (id: string) => {
    try {
      const res = await apiFetch(`/api/announcements/${id}`, {
        method: "DELETE"
      });
      if (res.ok) fetchAllData();
    } catch (e) {
      console.error(e);
    }
  };

  const handleCreateEvent = async (evt: Omit<PartyEvent, "id" | "registeredCount" | "registeredMemberIds">) => {
    try {
      const res = await apiFetch("/api/events", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(evt)
      });
      if (res.ok) fetchAllData();
    } catch (e) {
      console.error(e);
    }
  };

  const handleUpdateEvent = async (id: string, evt: Partial<PartyEvent>) => {
    try {
      const res = await apiFetch(`/api/events/${id}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(evt)
      });
      if (res.ok) fetchAllData();
    } catch (e) {
      console.error(e);
    }
  };

  const handleDeleteEvent = async (id: string) => {
    try {
      const res = await apiFetch(`/api/events/${id}`, {
        method: "DELETE"
      });
      if (res.ok) fetchAllData();
    } catch (e) {
      console.error(e);
    }
  };

  const handleUpdateLeadership = async (newLeadership: LeadershipMember[]) => {
    try {
      const res = await apiFetch("/api/admin/leadership", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(newLeadership)
      });
      if (res.ok) fetchAllData();
    } catch (e) {
      console.error(e);
    }
  };

  const handleUpdateMapStats = async (newMapStats: Record<string, MapProvinceStat>) => {
    try {
      const res = await apiFetch("/api/admin/map-stats", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(newMapStats)
      });
      if (res.ok) fetchAllData();
    } catch (e) {
      console.error(e);
    }
  };

  useEffect(() => {
    // Initial fetch on mount for all public & portal data
    fetchAllData();

    // Re-synchronize when user returns to window/tab
    const handleFocus = () => {
      fetchAllData();
    };
    window.addEventListener("focus", handleFocus);

    // Continuous real-time background synchronization between Member and Super Admin
    const syncInterval = setInterval(() => {
      if (!document.hidden) {
        fetchAllData();
      }
    }, 10000);

    return () => {
      window.removeEventListener("focus", handleFocus);
      clearInterval(syncInterval);
    };
  }, [member.id, isAuthenticated]);

  // Create member (Super Admin)
  const handleCreateMember = async (newMemberData: Partial<Member> & { password?: string }): Promise<boolean> => {
    try {
      const res = await apiFetch("/api/members", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(newMemberData)
      });
      if (res.ok) {
        showToast("Militante criado com sucesso!", "success");
        await fetchAllData();
        return true;
      }
      const err = await res.json().catch(() => ({}));
      showToast(err.error || "Erro ao criar militante.", "error");
      return false;
    } catch (e: any) {
      showToast(e?.message || "Erro ao criar militante.", "error");
      return false;
    }
  };

  // Update member locally & post update to server
  const handleUpdateMember = async (id: string, updatedData: Partial<Member>): Promise<boolean> => {
    try {
      const res = await apiFetch(`/api/members/${id}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(updatedData)
      });
      if (res.ok) {
        await fetchAllData();
        return true;
      }
      const err = await res.json().catch(() => ({}));
      showToast(err.error || "Erro ao atualizar militante.", "error");
      return false;
    } catch (e: any) {
      showToast(e?.message || "Erro ao atualizar militante.", "error");
      return false;
    }
  };

  const handleBulkUpdateMembers = async (ids: string[], action: string, value?: string): Promise<boolean> => {
    try {
      const res = await apiFetch("/api/members/bulk-update", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ids, action, value })
      });
      if (res.ok) {
        const data = await res.json().catch(() => ({}));
        showToast(`Ação aplicada a ${data.affectedCount ?? ids.length} militante(s).`, "success");
        await fetchAllData();
        return true;
      }
      const err = await res.json().catch(() => ({}));
      showToast(err.error || "Erro na ação em lote.", "error");
      return false;
    } catch (e: any) {
      showToast(e?.message || "Erro na ação em lote.", "error");
      return false;
    }
  };

  const handleWaiveDues = async (id: string): Promise<boolean> => {
    try {
      const res = await apiFetch(`/api/members/${id}/waive-dues`, {
        method: "POST"
      });
      if (res.ok) {
        showToast("Quotas em atraso isentadas com sucesso.", "success");
        await fetchAllData();
        return true;
      }
      const err = await res.json().catch(() => ({}));
      showToast(err.error || "Erro ao isentar quotas.", "error");
      return false;
    } catch (e: any) {
      showToast(e?.message || "Erro ao isentar quotas.", "error");
      return false;
    }
  };

  const handleResetMemberPassword = async (id: string, newPassword: string): Promise<boolean> => {
    try {
      const res = await apiFetch(`/api/members/${id}/reset-password`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ newPassword })
      });
      if (res.ok) {
        showToast("Palavra-passe do militante redefinida com sucesso.", "success");
        await fetchAllData();
        return true;
      }
      const err = await res.json().catch(() => ({}));
      showToast(err.error || "Erro ao redefinir palavra-passe.", "error");
      return false;
    } catch (e: any) {
      showToast(e?.message || "Erro ao redefinir palavra-passe.", "error");
      return false;
    }
  };

  const handleDeleteMember = async (id: string) => {
    try {
      const res = await apiFetch(`/api/members/${id}`, {
        method: "DELETE"
      });
      if (res.ok) {
        showToast("Registo de militante eliminado.", "success");
        await fetchAllData();
      } else {
        const err = await res.json().catch(() => ({}));
        showToast(err.error || "Erro ao eliminar militante.", "error");
      }
    } catch (e: any) {
      showToast(e?.message || "Erro ao eliminar militante.", "error");
    }
  };

  const handleMarkNotificationAsRead = async (id: string) => {
    try {
      const res = await apiFetch(`/api/admin/notifications/${id}/read`, {
        method: "POST"
      });
      if (res.ok) {
        fetchAllData();
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleClearAllNotifications = async () => {
    try {
      const res = await apiFetch("/api/admin/notifications/clear-all", {
        method: "POST"
      });
      if (res.ok) {
        setAdminNotifications([]);
        showToast("Todas as notificações foram limpas.", "success");
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleUpdateInventory = async (updatedInv: Partial<InventoryStats>) => {
    try {
      const res = await apiFetch("/api/inventory", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(updatedInv)
      });
      if (res.ok) {
        fetchAllData();
      }
    } catch (e) {
      console.error(e);
    }
  };

  // Poll Voting
  const handleCastVote = async (pollId: string, option: string) => {
    try {
      const res = await apiFetch(`/api/polls/${pollId}/vote`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ memberId: member.id, option })
      });
      if (res.ok) {
        fetchAllData();
      }
    } catch (e) {
      console.error(e);
    }
  };

  // Payment Processing
  const handleMakePayment = async (amount: number, purpose: string, method: string) => {
    try {
      const res = await apiFetch("/api/payments", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ memberId: member.id, amount, method, purpose })
      });
      if (res.ok) {
        fetchAllData();
      }
    } catch (e) {
      console.error(e);
    }
  };

  // Ticket submission
  const handleNewTicketSubmit = async (type: SupportTicket["type"], description: string) => {
    try {
      const res = await apiFetch("/api/tickets", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ memberId: member.id, type, description })
      });
      if (res.ok) {
        fetchAllData();
      }
    } catch (e) {
      console.error(e);
    }
  };

  // Reply to support ticket
  const handleTicketReply = async (ticketId: string, text: string) => {
    try {
      const res = await apiFetch(`/api/tickets/${ticketId}/replies`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sender: "member", senderName: member.fullName, text })
      });
      if (res.ok) {
        fetchAllData();
      }
    } catch (e) {
      console.error(e);
    }
  };

  // Super Admin: Update ticket status and assigned officer
  const handleUpdateTicketStatus = async (ticketId: string, status: SupportTicket["status"], assignedOfficer?: string) => {
    try {
      const res = await apiFetch(`/api/tickets/${ticketId}/status`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status, assignedOfficer })
      });
      if (res.ok) {
        fetchAllData();
      }
    } catch (e) {
      console.error(e);
    }
  };

  // Super Admin: Reply to ticket as officer
  const handleAdminTicketReply = async (ticketId: string, text: string) => {
    try {
      const res = await apiFetch(`/api/tickets/${ticketId}/replies`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sender: "officer", senderName: "Comando Central HQ", text })
      });
      if (res.ok) {
        fetchAllData();
      }
    } catch (e) {
      console.error(e);
    }
  };

  // Submit direct chat messages
  const handleChatSubmit = async (channelId: string, text: string) => {
    if (!text.trim()) {
      // Force update to catch simulated responses
      fetchAllData();
      return;
    }
    try {
      const res = await apiFetch(`/api/chats/${channelId}/messages`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sender: "member", senderName: member.fullName, text })
      });
      if (res.ok) {
        fetchAllData();
      }
    } catch (e) {
      console.error(e);
    }
  };

  // Register Event attendance
  const handleRegisterEvent = async (eventId: string) => {
    try {
      const res = await apiFetch(`/api/events/${eventId}/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ memberId: member.id })
      });
      if (res.ok) {
        fetchAllData();
      }
    } catch (e) {
      console.error(e);
    }
  };

  // Complete Academy masterclass course
  const handleCompleteCourse = async (courseId: string) => {
    try {
      const res = await apiFetch(`/api/courses/${courseId}/complete`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ memberId: member.id })
      });
      if (res.ok) {
        fetchAllData();
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleLoginSuccess = (user: any, role: "member" | "admin", token?: string) => {
    if (token) {
      setAuthToken(token);
    }
    setIsAuthenticated(true);
    setUserRole(role);
    setCurrentPortal(role);
    if (user) {
      setMember(user);
    }
  };

  const handleSignOut = () => {
    setAuthToken(null);
    setIsAuthenticated(false);
    setUserRole(null);
    setMembers([]);
    setTickets([]);
    setChatChannels([]);
    setAuditLogs([]);
    setAdminNotifications([]);
    setPayments([]);
    setPreviewMemberId("");
    setActiveView("website");
  };

  if (!isAuthenticated) {
    if (activeView === "auth") {
      return (
        <AuthPortal 
          onLoginSuccess={handleLoginSuccess} 
          onBackToWeb={() => setActiveView("website")}
          initialMode={authInitialMode}
        />
      );
    }
    return (
      <>
        <PublicWebsite 
          onNavigateToAuth={(mode) => {
            setAuthInitialMode(mode);
            setActiveView("auth");
          }}
          websiteConfig={websiteConfig}
          announcements={announcements}
          events={events}
          leadership={leadership}
          mapStats={mapStats}
          members={members}
          onOpenScanner={() => setIsScannerOpen(true)}
        />
        {isScannerOpen && (
          <CardVerificationScanner 
            members={members}
            onClose={() => setIsScannerOpen(false)}
          />
        )}
      </>
    );
  }

  if (previewPublicSite) {
    return (
      <div className="relative">
        <div className="sticky top-0 z-50 bg-slate-900 text-white px-4 py-2.5 flex items-center justify-between gap-4 shadow-lg border-b border-slate-700">
          <span className="text-xs font-semibold">
            Modo de Pré-visualização do Portal Público (Sessão Super Admin ativa)
          </span>
          <button
            type="button"
            onClick={() => setPreviewPublicSite(false)}
            className="px-3.5 py-1.5 bg-[#C8102E] hover:bg-red-700 text-white text-xs font-bold rounded-lg transition cursor-pointer shrink-0"
          >
            Voltar ao Painel Super Admin
          </button>
        </div>
        <PublicWebsite 
          onNavigateToAuth={() => setPreviewPublicSite(false)}
          websiteConfig={websiteConfig}
          announcements={announcements}
          events={events}
          leadership={leadership}
          mapStats={mapStats}
          members={members}
          onOpenScanner={() => setIsScannerOpen(true)}
        />
        {isScannerOpen && (
          <CardVerificationScanner 
            members={members}
            onClose={() => setIsScannerOpen(false)}
          />
        )}
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-white text-slate-800 flex flex-col font-sans relative overflow-hidden">
      {/* BACKGROUND WATERMARK GRAPHICS (Angola Map + MPLA supporters) */}
      <div className="absolute inset-0 pointer-events-none overflow-hidden z-0">
        {/* Angola Map Watermark SVG */}
        <div className="absolute -left-16 top-1/4 w-[400px] h-[400px] md:w-[600px] md:h-[600px] opacity-[0.08]">
          <svg viewBox="0 0 200 200" className="w-full h-full fill-[#FFCC00]">
            <path d="M73,34 L111,37 L122,50 L140,54 L138,71 L151,80 L147,105 L157,114 L154,124 L142,126 L126,155 L119,158 L111,146 L108,131 L89,127 L82,135 L80,147 L65,147 L58,111 L60,93 L54,77 L51,75 L52,65 L58,62 L63,64 L68,47 L66,39 Z" />
            <polygon points="100,85 104,97 116,97 106,105 110,117 100,109 90,117 94,105 84,97 96,97" fill="#C8102E" className="animate-pulse" />
          </svg>
        </div>

        {/* Supporters image watermark */}
        <div className="absolute -right-12 bottom-12 w-[350px] h-[350px] md:w-[550px] md:h-[550px] rounded-full overflow-hidden opacity-[0.11] blur-[0.5px]">
          <img 
            src="/src/assets/images/mpla_supporters_background_1784328681804.jpg" 
            alt="Militantes MPLA" 
            className="w-full h-full object-cover grayscale contrast-110 brightness-110"
            referrerPolicy="no-referrer"
          />
          <div className="absolute inset-0 bg-gradient-to-t from-white via-transparent to-white" />
          <div className="absolute inset-0 bg-gradient-to-r from-white via-transparent to-white" />
        </div>
      </div>

      {/* GLOBAL SYSTEM BAR / BRAND HEADER */}
      <header className="bg-white px-4 sm:px-6 lg:px-8 2xl:px-12 py-4 sticky top-0 z-40 shadow-sm">
        <div className="w-full flex flex-col sm:flex-row justify-between items-center gap-4">
          
          {/* Logo Title */}
          <div className="flex items-center gap-3">
            <div className="w-11 h-11 bg-transparent border-0 border-none outline-none ring-0 shadow-none flex items-center justify-center p-0 logo-transparent text-white">
              <img 
                src={LOCAL_MPLA_PARTY_LOGO} 
                alt="MPLA Logo" 
                className="w-full h-full object-contain bg-transparent border-0 border-none outline-none ring-0 logo-transparent"
              />
            </div>
            <div>
              <h1 className="font-display font-extrabold text-slate-900 tracking-tight text-base sm:text-lg flex items-center gap-1.5">
                MPLA Portal Unificado
                <span className="text-[10px] font-mono font-bold uppercase tracking-wider bg-red-50 text-[#D3122A] px-2 py-0.5 rounded">
                  {userRole === "admin" ? "HQ ADMIN" : "SECURE"}
                </span>
              </h1>
              <p className="text-[10px] text-slate-400 font-mono">
                {userRole === "admin" ? "Super Admin Command Centre" : "MPLA Africa do Sul - Auto-Serviço"}
              </p>
            </div>
          </div>

          {/* Secure Workspace Header / Profiles and Logout */}
          <div className="flex items-center gap-4">
            {/* Sector indicator badge */}
            <span className={`text-[11px] font-bold px-3 py-1.5 rounded-xl border ${
              userRole === "admin" 
                ? "bg-red-50 text-[#D3122A] border-red-200" 
                : "bg-green-50 text-green-700 border-green-200"
            }`}>
              {userRole === "admin" ? "🛡️ Comando Central HQ" : "👤 Acesso Membro Oficial"}
            </span>

            {userRole === "admin" && (
              <button 
                onClick={() => {
                  const next = currentPortal === "admin" ? "member" : "admin";
                  setCurrentPortal(next);
                  setMemberTab("dashboard");
                  if (next === "member" && !previewMemberId && members.length > 0) {
                    setPreviewMemberId(members[0].id);
                  }
                }}
                className="text-xs font-bold bg-[#D3122A] hover:bg-red-700 text-white px-3.5 py-2 rounded-xl transition shadow-md shadow-red-100 cursor-pointer"
              >
                {currentPortal === "admin" ? "Visualizar Como Membro" : "Voltar ao Super Admin"}
              </button>
            )}

            {/* Profile badge */}
            <div className="hidden md:flex items-center gap-2 border-l border-slate-200 pl-4">
              {userRole === "admin" ? (
                <div className="w-8 h-8 rounded-full bg-slate-900 border border-slate-200 shadow-xs flex items-center justify-center p-1">
                  <img src={LOCAL_MPLA_PARTY_LOGO} alt="Super Admin" className="w-full h-full object-contain" />
                </div>
              ) : member.photo ? (
                <img 
                  src={member.photo} 
                  alt={member.fullName} 
                  className="w-8 h-8 rounded-full object-cover border border-slate-200 shadow-xs" 
                  referrerPolicy="no-referrer"
                />
              ) : (
                <div className="w-8 h-8 rounded-full bg-[#C8102E] text-white text-[11px] font-bold flex items-center justify-center border border-slate-200 shadow-xs">
                  {getInitials(member.fullName)}
                </div>
              )}
              <div className="text-left leading-none">
                <p className="text-xs font-bold text-slate-900 mb-0.5">{userRole === "admin" ? "Super Admin" : member.fullName}</p>
                <p className="text-[10px] text-slate-500 font-mono">
                  {userRole === "admin" ? "Sessão de Comando" : (member.membershipNo || "Militante")}
                </p>
              </div>
            </div>

            {/* Red Sign Out Button */}
            <button
              onClick={handleSignOut}
              className="flex items-center gap-2 text-xs font-bold border border-slate-200 text-slate-700 hover:text-red-600 hover:bg-red-50 hover:border-red-200 px-4 py-2 rounded-xl transition cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" />
              Sign Out
            </button>
          </div>
        </div>
      </header>

      {/* CORE WRAPPER LAYOUT */}
      <main className="flex-1 w-full p-4 md:p-6 lg:p-8 2xl:px-12 flex flex-col md:flex-row gap-8">
        
        {/* SIDEBAR SUB-NAVIGATION */}
        <aside className="w-full md:w-[280px] shrink-0 space-y-6">
          {currentPortal === "member" ? (
            /* MEMBER PORTAL NAVIGATION */
            <div className="bg-[#0F172A] p-4 rounded-2xl border border-slate-800 shadow-xl space-y-4">
              <div>
                <p className="text-[9px] uppercase font-mono tracking-widest text-slate-500 font-bold px-3 mb-2">Painel de Auto-Serviço</p>
                <div className="space-y-1 max-h-[380px] overflow-y-auto pr-1">
                  {[
                    { key: "dashboard", label: "Painel Principal", icon: Compass },
                    { key: "profile", label: "Meu Perfil Completo", icon: User },
                    { key: "card", label: "Cartão de Membro Digital", icon: CreditCard },
                    { key: "status", label: "Estado de Membro", icon: ShieldCheck },
                    { key: "documents", label: "Documentos & Biblioteca", icon: FileText },
                    { key: "payments", label: "Pagamentos & Quotas", icon: DollarSign },
                    { key: "events", label: "Eventos & Calendário", icon: Calendar },
                    { key: "learning", label: "Ideologia & Formação", icon: Award },
                    { key: "volunteering", label: "Voluntariado & Missões", icon: Target },
                    { key: "directory", label: "Diretório de Membros", icon: Users },
                    { key: "benefits", label: "Benefícios & Medalhas", icon: Gift },
                    { key: "messages", label: "Mensagens", icon: MessageSquare },
                    { key: "community", label: "Comunidade", icon: Users },
                    { key: "committee", label: "Comité", icon: MapPin },
                    { key: "feedback", label: "Suporte & Reclamações", icon: HelpCircle },
                    { key: "settings", label: "Definições & Segurança", icon: Settings }
                  ].map((tab) => (
                    <button
                      key={tab.key}
                      onClick={() => setMemberTab(tab.key)}
                      className={`w-full text-left p-2.5 rounded-xl text-xs font-semibold flex items-center justify-between transition cursor-pointer ${
                        memberTab === tab.key
                          ? "bg-[#C8102E] text-white font-bold shadow-lg shadow-red-500/10"
                          : "text-slate-400 hover:bg-slate-800/60 hover:text-white"
                      }`}
                    >
                      <span className="flex items-center gap-2.5">
                        <tab.icon className="w-4 h-4 shrink-0" />
                        {tab.label}
                      </span>
                      <ChevronRight className="w-3.5 h-3.5 opacity-60" />
                    </button>
                  ))}
                </div>
              </div>

              {/* Need Help? Bottom of left sidebar */}
              <div className="pt-4 border-t border-slate-800 space-y-3">
                <p className="text-[9px] uppercase font-mono tracking-widest text-slate-500 font-bold px-3">Precisa de Ajuda?</p>
                <div className="space-y-1 px-3">
                  <button 
                    onClick={() => setMemberTab("messages")}
                    className="w-full text-left text-[11px] text-slate-400 hover:text-[#FFCC00] flex items-center gap-2 transition cursor-pointer"
                  >
                    <span className="w-1.5 h-1.5 rounded-full bg-green-500" />
                    Chat de Suporte
                  </button>
                  <button 
                    onClick={() => setMemberTab("committee")}
                    className="w-full text-left text-[11px] text-slate-400 hover:text-[#C8102E] flex items-center gap-2 transition cursor-pointer"
                  >
                    <span className="w-1.5 h-1.5 rounded-full bg-red-500" />
                    Contacto do Comité
                  </button>
                </div>
              </div>
            </div>
          ) : (
            /* SUPER ADMIN PORTAL NAVIGATION */
            <div className="bg-[#0F172A] p-4 rounded-xl border border-slate-800 shadow-lg space-y-2">
              <p className="text-[9px] uppercase font-mono tracking-widest text-slate-500 font-bold px-3 mb-2">Comando Central Super Admin</p>
              
              {[
                { key: "dashboard", label: "Gestão de Militantes", icon: Layers },
                { key: "finance", label: "Finanças & Absa Pay", icon: DollarSign },
                { key: "cms", label: "Gestão do Site Público (CMS)", icon: Globe },
                { key: "executive", label: "Comando Executivo & BI", icon: BarChart3 },
                { key: "cards", label: "Fila de Cartões & Stock", icon: Calendar },
                { key: "integrations", label: "Centro de Integrações", icon: Network },
                { key: "system", label: "Administração do Sistema", icon: Settings },
                { key: "ai", label: "Inteligência & Auditoria AI", icon: Bot }
              ].map((tab) => (
                <button
                  key={tab.key}
                  onClick={() => setAdminTab(tab.key as any)}
                  className={`w-full text-left p-3 rounded-lg text-xs font-semibold flex items-center justify-between transition cursor-pointer ${
                    adminTab === tab.key
                      ? "bg-[#C8102E] text-white font-bold shadow-md shadow-red-500/20"
                      : "text-slate-400 hover:bg-slate-800 hover:text-white"
                  }`}
                >
                  <span className="flex items-center gap-2">
                    <tab.icon className="w-4 h-4" />
                    {tab.label}
                  </span>
                  <ChevronRight className="w-3.5 h-3.5 opacity-60" />
                </button>
              ))}

              <div className="pt-4 border-t border-slate-800 text-center">
                <div className="inline-flex items-center gap-1 text-[10px] text-slate-500 font-mono">
                  <span className="w-1.5 h-1.5 rounded-full bg-blue-500 animate-pulse" />
                  HQ Officer Auth
                </div>
              </div>
            </div>
          )}

          {/* Mini Info banner in sidebar */}
          <div className="bg-slate-800/80 text-white p-5 rounded-xl border border-slate-700/50 space-y-3.5 relative overflow-hidden shadow-sm">
            <div className="absolute right-0 bottom-0 opacity-15 flex items-center justify-center">
              <img 
                src={LOCAL_MPLA_PARTY_LOGO} 
                className="w-24 h-24 object-contain transform translate-x-4 translate-y-4" 
                alt="MPLA" 
              />
            </div>
            <div className="space-y-1">
              <p className="text-[9px] uppercase tracking-wider font-mono text-[#FFCC00] font-bold">Credenciais MPLA</p>
              <h3 className="font-display font-bold text-xs">Governação Democrática Central</h3>
            </div>
            <p className="text-[10px] text-slate-300 leading-relaxed font-medium">Esta aplicação está homologada para operações regionais e municipais sob a direcção do Comité de Especialidade.</p>
          </div>
        </aside>

        {/* CORE PORTAL MAIN CONTAINER PANE */}
        <section className="flex-1 space-y-8 min-w-0">
          {currentPortal === "member" ? (
            /* MEMBER VIEW CONTROLLER */
            (() => {
              const effectiveMember =
                userRole === "admin"
                  ? members.find(m => m.id === previewMemberId) || members[0] || member
                  : member;
              return (
                <div className="space-y-4">
                  {userRole === "admin" && (
                    <div className="bg-amber-50 border border-amber-200 rounded-xl p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
                      <span className="font-semibold text-amber-900">
                        Modo de Pré-visualização de Militante {members.length === 0 ? "(sem militantes registados)" : ""}
                      </span>
                      {members.length > 0 && (
                        <select
                          value={effectiveMember.id}
                          onChange={(e) => setPreviewMemberId(e.target.value)}
                          className="px-3 py-1.5 bg-white border border-amber-300 rounded-lg text-xs font-medium outline-none"
                        >
                          {members.map(m => (
                            <option key={m.id} value={m.id}>
                              {m.fullName} ({m.membershipNo})
                            </option>
                          ))}
                        </select>
                      )}
                    </div>
                  )}
                  <MemberPortalViews
                    member={effectiveMember}
                    activeSubTab={memberTab}
                    onChangeTab={setMemberTab}
                    onUpdateProfile={(data) => handleUpdateMember(effectiveMember.id, data)}
                    onMakePayment={handleMakePayment}
                    onRegisterEvent={handleRegisterEvent}
                    onCompleteCourse={handleCompleteCourse}
                    onCastVote={handleCastVote}
                    events={events}
                    courses={courses}
                    polls={polls}
                    announcements={announcements}
                    tickets={tickets}
                    onSubmitTicket={handleNewTicketSubmit}
                    onSubmitTicketReply={handleTicketReply}
                  />
                </div>
              );
            })()
          ) : (
            /* CENTRAL ADMIN VIEW CONTROLLER */
            <>
              {adminTab === "dashboard" && (
                <div className="animate-fade-in">
                  <AdminDashboard 
                    members={members} 
                    auditLogs={auditLogs} 
                    notifications={adminNotifications}
                    tickets={tickets}
                    courses={courses}
                    events={events}
                    onMarkNotificationAsRead={handleMarkNotificationAsRead}
                    onClearAllNotifications={handleClearAllNotifications}
                    onCreateMember={handleCreateMember}
                    onUpdateMember={handleUpdateMember}
                    onBulkUpdateMembers={handleBulkUpdateMembers}
                    onWaiveDues={handleWaiveDues}
                    onResetMemberPassword={handleResetMemberPassword}
                    onDeleteMember={handleDeleteMember} 
                    onReplyTicket={handleAdminTicketReply}
                    onUpdateTicketStatus={handleUpdateTicketStatus}
                    onOpenScanner={() => setIsScannerOpen(true)}
                  />
                </div>
              )}

              {adminTab === "finance" && (
                <div className="animate-fade-in">
                  <AdminPaymentManagement />
                </div>
              )}

              {adminTab === "cms" && (
                <div className="animate-fade-in">
                  <AdminWebsiteCMS 
                    announcements={announcements}
                    events={events}
                    websiteConfig={websiteConfig}
                    leadership={leadership}
                    mapStats={mapStats}
                    onUpdateWebsiteConfig={handleUpdateWebsiteConfig}
                    onCreateAnnouncement={handleCreateAnnouncement}
                    onUpdateAnnouncement={handleUpdateAnnouncement}
                    onDeleteAnnouncement={handleDeleteAnnouncement}
                    onCreateEvent={handleCreateEvent}
                    onUpdateEvent={handleUpdateEvent}
                    onDeleteEvent={handleDeleteEvent}
                    onUpdateLeadership={handleUpdateLeadership}
                    onUpdateMapStats={handleUpdateMapStats}
                    onPreviewSite={() => {
                      setPreviewPublicSite(true);
                      window.scrollTo({ top: 0, behavior: "smooth" });
                    }}
                  />
                </div>
              )}

              {adminTab === "cards" && (
                <div className="animate-fade-in">
                  <AdminCardCentre 
                    members={members} 
                    inventory={inventory} 
                    onUpdateMember={handleUpdateMember} 
                    onUpdateInventory={handleUpdateInventory} 
                    onOpenScanner={() => setIsScannerOpen(true)}
                  />
                </div>
              )}

              {adminTab === "ai" && (
                <div className="animate-fade-in">
                  <AdminAICentre 
                    members={members}
                    onDeleteMember={handleDeleteMember}
                  />
                </div>
              )}

              {adminTab === "executive" && (
                <div className="animate-fade-in">
                  <AdminExecutiveCentre 
                    members={members}
                    payments={payments}
                    tickets={tickets}
                    notifications={adminNotifications}
                    inventory={inventory}
                    events={events}
                  />
                </div>
              )}

              {adminTab === "integrations" && (
                <div className="animate-fade-in">
                  <AdminIntegrationCentre auditLogs={auditLogs} />
                </div>
              )}

              {adminTab === "system" && (
                <div className="animate-fade-in">
                  <AdminSystemCentre onRefreshAll={fetchAllData} />
                </div>
              )}
            </>
          )}
        </section>
      </main>

      {/* SECURE SYSTEM FOOTER */}
      <footer className="bg-white border-t border-slate-200 py-6 px-4 sm:px-6 lg:px-8 2xl:px-12 mt-12 text-center text-xs text-slate-500">
        <div className="w-full flex flex-col md:flex-row justify-between items-center gap-4">
          <p className="font-semibold text-slate-700">© {new Date().getFullYear()} MPLA AFRICA DO SUL. Todos os direitos reservados. Em conformidade com a Carta Constitucional.</p>
          <div className="flex flex-col sm:flex-row items-center gap-2 sm:gap-3 text-xs font-medium text-slate-600">
            <span>Developed by <strong className="text-slate-800">Neuro AI Development</strong> <a href="https://neuroaidev.co.za" target="_blank" rel="noopener noreferrer" className="text-[#C8102E] font-mono hover:underline font-bold">neuroaidev.co.za</a></span>
          </div>
        </div>
      </footer>

      {isScannerOpen && (
        <CardVerificationScanner 
          members={members}
          onClose={() => setIsScannerOpen(false)}
        />
      )}
    </div>
  );
}
