import React, { useMemo, useState } from "react";
import { 
  TrendingUp, Map, PieChart, CheckSquare, DollarSign, 
  Activity, AlertTriangle, Percent, ShieldCheck, BarChart3, 
  Bell, Package, Calendar
} from "lucide-react";
import { Member, PaymentLog, SupportTicket, AdminNotification, InventoryStats, PartyEvent } from "../types";

interface ExecutiveCentreProps {
  members: Member[];
  payments?: PaymentLog[];
  tickets?: SupportTicket[];
  notifications?: AdminNotification[];
  inventory?: InventoryStats;
  events?: PartyEvent[];
}

const MONTH_LABELS = ["JAN", "FEV", "MAR", "ABR", "MAI", "JUN", "JUL", "AGO", "SET", "OUT", "NOV", "DEZ"];

export default function AdminExecutiveCentre({
  members,
  payments = [],
  tickets = [],
  notifications = [],
  inventory,
  events = []
}: ExecutiveCentreProps) {
  const [dismissedAlertIds, setDismissedAlertIds] = useState<string[]>([]);

  const totalMembers = members.length;
  const activeCount = members.filter(m => m.status === "Active").length;
  const pendingCount = members.filter(m => m.status === "Pending Verification").length;
  const suspendedCount = members.filter(m => m.status === "Suspended").length;

  // Real financial metrics from actual payment logs and member arrears
  const totalOutstanding = members.reduce((sum, m) => sum + (Number(m.outstandingBalance) || 0), 0);
  const totalCollected = payments
    .filter(p => p.status === "Successful")
    .reduce((sum, p) => sum + (Number(p.amount) || 0), 0);

  // Retention rate derived from active vs non-suspended/inactive members
  const retentionRate = totalMembers > 0
    ? Math.round((activeCount / totalMembers) * 1000) / 10
    : 0;

  // Dynamic provincial distribution from live members
  const provinceStats = useMemo(() => {
    const counts: Record<string, number> = {};
    members.forEach(m => {
      const prov = m.province || "Não Especificada";
      counts[prov] = (counts[prov] || 0) + 1;
    });
    return Object.entries(counts)
      .map(([name, count]) => ({
        name,
        count,
        percentage: totalMembers > 0 ? Math.round((count / totalMembers) * 100) : 0
      }))
      .sort((a, b) => b.count - a.count);
  }, [members, totalMembers]);

  // Demographics
  const maleCount = members.filter(m => (m.gender as string) === "Male" || (m.gender as string) === "Masculino").length;
  const femaleCount = members.filter(m => (m.gender as string) === "Female" || (m.gender as string) === "Feminino").length;
  const otherGenderCount = totalMembers - maleCount - femaleCount;

  const currentYear = new Date().getFullYear();
  const ageRanges = { youth: 0, middle: 0, senior: 0, unknown: 0 };
  members.forEach(m => {
    if (m.dob) {
      const birthYear = parseInt(String(m.dob).split("-")[0], 10);
      if (!Number.isNaN(birthYear) && birthYear > 1900 && birthYear <= currentYear) {
        const age = currentYear - birthYear;
        if (age <= 35) ageRanges.youth++;
        else if (age <= 50) ageRanges.middle++;
        else ageRanges.senior++;
        return;
      }
    }
    ageRanges.unknown++;
  });

  // Top occupations
  const topOccupations = useMemo(() => {
    const map: Record<string, number> = {};
    members.forEach(m => {
      const occ = (m.occupation || "").trim() || "Não especificado";
      map[occ] = (map[occ] || 0) + 1;
    });
    return Object.entries(map)
      .map(([name, count]) => ({ name, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 5);
  }, [members]);

  // Card production metrics computed strictly from real member statuses
  const printingCount = members.filter(m => ["Printing", "Quality Check"].includes(m.physicalCardStatus)).length;
  const readyCount = members.filter(m => ["Approved", "Ready for Dispatch", "In Transit", "Available for Collection"].includes(m.physicalCardStatus)).length;
  const collectedCount = members.filter(m => m.physicalCardStatus === "Collected").length;
  const cardFulfillmentRate = totalMembers > 0
    ? Math.round(((collectedCount + readyCount) / totalMembers) * 1000) / 10
    : 0;

  // Scores clamped safely within 0..100
  const engagementScore = totalMembers > 0
    ? Math.min(100, Math.max(0, Math.round((activeCount / totalMembers) * 85 + (collectedCount / totalMembers) * 15)))
    : 0;
  const healthIndex = totalMembers > 0
    ? Math.min(100, Math.max(0, Math.round(((activeCount / totalMembers) * 100) - ((suspendedCount / totalMembers) * 35))))
    : 0;

  // Dynamic 6-month cumulative registration series
  const monthlySeries = useMemo(() => {
    const now = new Date();
    const buckets: Array<{ label: string; year: number; month: number; count: number; cumulative: number }> = [];
    for (let i = 5; i >= 0; i--) {
      const d = new Date(now.getFullYear(), now.getMonth() - i, 1);
      buckets.push({
        label: MONTH_LABELS[d.getMonth()],
        year: d.getFullYear(),
        month: d.getMonth(),
        count: 0,
        cumulative: 0
      });
    }
    let priorCount = 0;
    const firstStart = new Date(buckets[0].year, buckets[0].month, 1).getTime();

    members.forEach(m => {
      if (!m.registrationDate) return;
      const dt = new Date(m.registrationDate);
      if (Number.isNaN(dt.getTime())) return;
      if (dt.getTime() < firstStart) {
        priorCount++;
        return;
      }
      const b = buckets.find(item => item.year === dt.getFullYear() && item.month === dt.getMonth());
      if (b) b.count++;
    });

    let running = priorCount;
    buckets.forEach(b => {
      running += b.count;
      b.cumulative = running;
    });
    return buckets;
  }, [members]);

  const maxSeriesVal = Math.max(1, ...monthlySeries.map(b => b.cumulative));
  const svgPoints = monthlySeries.map((b, i) => {
    const x = Math.round((i / Math.max(1, monthlySeries.length - 1)) * 580) + 10;
    const y = Math.round(180 - (b.cumulative / maxSeriesVal) * 150);
    return { x, y, ...b };
  });
  const linePath = svgPoints.map((p, i) => `${i === 0 ? "M" : "L"}${p.x},${p.y}`).join(" ");
  const areaPath = `${linePath} L${svgPoints[svgPoints.length - 1]?.x || 590},195 L${svgPoints[0]?.x || 10},195 Z`;
  const growthDelta = (() => {
    const start = monthlySeries[0]?.cumulative || 0;
    const end = monthlySeries[monthlySeries.length - 1]?.cumulative || 0;
    if (start === 0) return end > 0 ? `+${end} novos` : "0%";
    const pct = Math.round(((end - start) / start) * 100);
    return `${pct >= 0 ? "+" : ""}${pct}% (6 meses)`;
  })();

  // Dynamic committee rankings computed from live members
  const committeeRankings = useMemo(() => {
    const groups: Record<string, { total: number; active: number; paidUp: number; collected: number }> = {};
    members.forEach(m => {
      const name = m.committee || "Sem Comité Atribuído";
      if (!groups[name]) groups[name] = { total: 0, active: 0, paidUp: 0, collected: 0 };
      groups[name].total++;
      if (m.status === "Active") groups[name].active++;
      if ((Number(m.outstandingBalance) || 0) === 0) groups[name].paidUp++;
      if (m.physicalCardStatus === "Collected" || m.physicalCardStatus === "Available for Collection") {
        groups[name].collected++;
      }
    });
    return Object.entries(groups)
      .map(([name, g]) => {
        const score = Math.round(((g.active / g.total) * 50 + (g.paidUp / g.total) * 35 + (g.collected / g.total) * 15) * 10) / 10;
        const trend = score >= 85 ? "Em Alta" : score >= 60 ? "Estável" : "Atenção";
        return { name, total: g.total, active: g.active, score, trend };
      })
      .sort((a, b) => b.score - a.score || b.total - a.total)
      .slice(0, 5);
  }, [members]);

  // Real dynamic executive alerts derived from actual state
  const dynamicAlerts = useMemo(() => {
    const list: Array<{ id: string; type: "critical" | "warning" | "info"; title: string; desc: string; meta: string }> = [];
    if (pendingCount > 0) {
      list.push({
        id: "pending-approvals",
        type: "warning",
        title: `${pendingCount} Candidatura(s) Pendente(s)`,
        desc: "Existem militantes a aguardar validação documental e aprovação pelo Super Admin.",
        meta: "Fila de Verificação"
      });
    }
    const openTickets = tickets.filter(t => t.status === "Open" || t.status === "In Progress").length;
    if (openTickets > 0) {
      list.push({
        id: "open-tickets",
        type: "critical",
        title: `${openTickets} Pedido(s) de Apoio em Aberto`,
        desc: "Tickets de militantes aguardam resposta ou conclusão pelo Gabinete Central.",
        meta: "Apoio ao Militante"
      });
    }
    if (inventory && inventory.blankCards < 100) {
      list.push({
        id: "low-stock",
        type: "warning",
        title: "Stock de Cartões PVC Baixo",
        desc: `Restam apenas ${inventory.blankCards} cartão(ões) virgem(ns) em armazém.`,
        meta: "Logística de Cartões"
      });
    }
    if (totalOutstanding > 0) {
      list.push({
        id: "outstanding-dues",
        type: "warning",
        title: `Quotas em Atraso: R${totalOutstanding.toLocaleString("pt-PT")}`,
        desc: "Valor acumulado pendente de regularização ou isenção administrativa.",
        meta: "Financeiro"
      });
    }
    const unreadNotifs = notifications.filter(n => !n.read).length;
    if (unreadNotifs > 0) {
      list.push({
        id: "unread-notifs",
        type: "info",
        title: `${unreadNotifs} Notificação(ões) por Ler`,
        desc: "Consulte o separador de notificações para rever inscrições e respostas recentes.",
        meta: "Sistema"
      });
    }
    const upcomingEvents = events.filter(e => e.status === "Upcoming").length;
    if (upcomingEvents > 0) {
      list.push({
        id: "upcoming-events",
        type: "info",
        title: `${upcomingEvents} Evento(s) Agendado(s)`,
        desc: "Atividades oficiais em calendário disponíveis para inscrição dos militantes.",
        meta: "Calendário"
      });
    }
    return list.filter(a => !dismissedAlertIds.includes(a.id));
  }, [pendingCount, tickets, inventory, totalOutstanding, notifications, events, dismissedAlertIds]);

  return (
    <div className="space-y-6" id="executive-command-centre">
      {/* HEADER */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 bg-white p-6 rounded-xl border border-slate-200 shadow-xs">
        <div>
          <h2 className="text-xl font-display font-extrabold text-slate-900 flex items-center gap-2">
            <Activity className="w-6 h-6 text-[#D3122A]" />
            Centro de Comando Executivo
          </h2>
          <p className="text-xs text-slate-500 mt-1">
            Indicadores reais calculados diretamente a partir da base de dados de militantes, pagamentos, tickets e stock.
          </p>
        </div>
        <div className="flex items-center gap-2 bg-slate-100 text-slate-700 font-mono font-bold text-[10px] px-3 py-1.5 rounded-lg uppercase tracking-wider">
          <Calendar className="w-3.5 h-3.5 text-[#D3122A]" />
          Ano {currentYear} • {totalMembers} Registo(s)
        </div>
      </div>

      {/* STRATEGIC KPIS GRID */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        {[
          { label: "Índice de Engajamento", value: `${engagementScore}%`, desc: "Militantes ativos e cartões levantados", icon: Activity, progress: engagementScore, color: "text-[#D3122A] bg-red-50" },
          { label: "Saúde Organizacional", value: `${healthIndex}/100`, desc: "Proporção de registos regulares", icon: ShieldCheck, progress: healthIndex, color: "text-emerald-600 bg-emerald-50" },
          { label: "Quotas Recebidas (Real)", value: `R${totalCollected.toLocaleString("pt-PT")}`, desc: `${payments.filter(p => p.status === "Successful").length} pagamento(s) confirmado(s)`, icon: DollarSign, progress: (totalCollected + totalOutstanding) > 0 ? Math.round((totalCollected / (totalCollected + totalOutstanding)) * 100) : 0, color: "text-[#D3122A] bg-red-50" },
          { label: "Taxa de Ativação", value: `${retentionRate}%`, desc: `${activeCount} ativo(s) de ${totalMembers} total`, icon: Percent, progress: retentionRate, color: "text-amber-600 bg-amber-50" }
        ].map((kpi, idx) => (
          <div key={idx} className="bg-white p-5 rounded-xl border border-slate-200 shadow-xs flex flex-col justify-between space-y-4">
            <div className="flex justify-between items-start gap-2">
              <div>
                <p className="text-[10px] uppercase font-mono tracking-wider text-slate-400 font-bold">{kpi.label}</p>
                <h3 className="text-lg font-extrabold font-mono text-slate-800 mt-1">{kpi.value}</h3>
              </div>
              <div className={`p-2 rounded-lg ${kpi.color} shrink-0`}>
                <kpi.icon className="w-4.5 h-4.5" />
              </div>
            </div>
            <div className="space-y-1">
              <div className="h-1.5 w-full bg-slate-100 rounded-full overflow-hidden">
                <div className="h-full bg-[#D3122A] rounded-full transition-all duration-500" style={{ width: `${Math.min(100, Math.max(0, kpi.progress))}%` }} />
              </div>
              <p className="text-[10px] text-slate-400 font-mono">{kpi.desc}</p>
            </div>
          </div>
        ))}
      </div>

      {/* GROWTH TIMELINE & GEOGRAPHY */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-8 bg-white p-6 rounded-xl border border-slate-200 shadow-sm space-y-4">
          <div className="flex justify-between items-center border-b border-slate-100 pb-3">
            <div>
              <h3 className="font-display font-bold text-slate-800 text-sm flex items-center gap-1.5">
                <TrendingUp className="w-4.5 h-4.5 text-blue-600" />
                Crescimento Acumulado de Militantes (Últimos 6 Meses)
              </h3>
              <p className="text-[10px] text-slate-400 font-mono mt-0.5">
                Baseado nas datas reais de registo ({monthlySeries[0]?.label} - {monthlySeries[5]?.label} {currentYear})
              </p>
            </div>
            <span className="text-[10px] font-mono font-bold text-emerald-700 bg-emerald-50 px-2.5 py-1 rounded-full">
              {growthDelta}
            </span>
          </div>

          <div className="h-64 flex flex-col justify-between pt-4">
            <div className="relative flex-1">
              <svg className="w-full h-full" viewBox="0 0 600 200" preserveAspectRatio="none">
                <defs>
                  <linearGradient id="growthGradLive" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#D3122A" stopOpacity="0.35" />
                    <stop offset="100%" stopColor="#D3122A" stopOpacity="0.0" />
                  </linearGradient>
                </defs>
                <line x1="0" y1="50" x2="600" y2="50" stroke="#F1F5F9" strokeWidth="1" strokeDasharray="4,4" />
                <line x1="0" y1="100" x2="600" y2="100" stroke="#F1F5F9" strokeWidth="1" strokeDasharray="4,4" />
                <line x1="0" y1="150" x2="600" y2="150" stroke="#F1F5F9" strokeWidth="1" strokeDasharray="4,4" />
                <path d={areaPath} fill="url(#growthGradLive)" />
                <path d={linePath} fill="none" stroke="#D3122A" strokeWidth="3.5" strokeLinecap="round" strokeLinejoin="round" />
                {svgPoints.map((pt, idx) => (
                  <circle key={idx} cx={pt.x} cy={pt.y} r={idx === svgPoints.length - 1 ? 6 : 4.5} fill={idx === svgPoints.length - 1 ? "#D3122A" : "#FFFFFF"} stroke="#D3122A" strokeWidth="2.5" />
                ))}
              </svg>
              <div className="absolute right-3 top-1 bg-slate-900 text-white font-mono font-bold text-[10px] px-2.5 py-1 rounded shadow-md">
                Ativos: {activeCount} / Total: {totalMembers}
              </div>
            </div>
            <div className="flex justify-between text-[10px] font-mono text-slate-500 font-bold border-t border-slate-100 pt-3 px-1">
              {monthlySeries.map((b, i) => (
                <span key={i}>{b.label} ({b.cumulative})</span>
              ))}
            </div>
          </div>
        </div>

        <div className="lg:col-span-4 bg-white p-6 rounded-xl border border-slate-200 shadow-sm space-y-4">
          <div className="border-b border-slate-100 pb-3">
            <h3 className="font-display font-bold text-slate-800 text-sm flex items-center gap-1.5">
              <Map className="w-4.5 h-4.5 text-[#D3122A]" />
              Distribuição Geográfica
            </h3>
            <p className="text-[10px] text-slate-400 font-mono mt-0.5">Regiões reais com militantes registados</p>
          </div>

          <div className="space-y-3 max-h-[250px] overflow-y-auto pr-1">
            {provinceStats.length === 0 ? (
              <p className="text-xs text-slate-400 text-center py-10">Sem militantes registados ainda.</p>
            ) : (
              provinceStats.map((prov, i) => (
                <div key={prov.name} className="space-y-1.5">
                  <div className="flex justify-between text-xs font-semibold">
                    <span className="text-slate-700 truncate font-mono">{prov.name}</span>
                    <span className="text-slate-500 font-mono shrink-0 ml-2">{prov.count} ({prov.percentage}%)</span>
                  </div>
                  <div className="h-2 w-full bg-slate-100 rounded-full overflow-hidden">
                    <div
                      className={`h-full rounded-full transition-all duration-500 ${i === 0 ? "bg-[#D3122A]" : i === 1 ? "bg-[#FFCC00]" : "bg-slate-400"}`}
                      style={{ width: `${Math.max(2, prov.percentage)}%` }}
                    />
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* DEMOGRAPHICS, OCCUPATIONS & LIVE COMMITTEE RANKINGS */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <div className="bg-white p-5 rounded-xl border border-slate-200 shadow-xs space-y-4">
          <div className="border-b border-slate-100 pb-2.5">
            <h4 className="font-display font-bold text-slate-800 text-xs flex items-center gap-1.5">
              <PieChart className="w-4 h-4 text-blue-600" />
              Demografia de Idade e Género
            </h4>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
            <div className="p-2 bg-slate-50 rounded-lg text-center">
              <p className="text-xs font-mono font-extrabold text-blue-600">{ageRanges.youth}</p>
              <p className="text-[9px] text-slate-500">18-35</p>
            </div>
            <div className="p-2 bg-slate-50 rounded-lg text-center">
              <p className="text-xs font-mono font-extrabold text-indigo-600">{ageRanges.middle}</p>
              <p className="text-[9px] text-slate-500">36-50</p>
            </div>
            <div className="p-2 bg-slate-50 rounded-lg text-center">
              <p className="text-xs font-mono font-extrabold text-slate-700">{ageRanges.senior}</p>
              <p className="text-[9px] text-slate-500">51+</p>
            </div>
            <div className="p-2 bg-slate-50 rounded-lg text-center">
              <p className="text-xs font-mono font-extrabold text-slate-400">{ageRanges.unknown}</p>
              <p className="text-[9px] text-slate-500">N/D</p>
            </div>
          </div>
          <div className="space-y-2 pt-2">
            {[
              { label: "Masculino", count: maleCount, color: "bg-blue-600" },
              { label: "Feminino", count: femaleCount, color: "bg-pink-500" },
              { label: "Outro / N/D", count: otherGenderCount, color: "bg-slate-400" }
            ].map((g, idx) => {
              const pct = totalMembers > 0 ? Math.round((g.count / totalMembers) * 100) : 0;
              return (
                <div key={idx} className="flex items-center gap-3">
                  <span className="text-[10px] font-semibold text-slate-600 w-24 shrink-0 font-mono">{g.label}</span>
                  <div className="flex-1 h-2 bg-slate-100 rounded-full overflow-hidden">
                    <div className={`h-full ${g.color}`} style={{ width: `${pct}%` }} />
                  </div>
                  <span className="text-[10px] font-mono text-slate-500 font-bold w-12 text-right">{g.count} ({pct}%)</span>
                </div>
              );
            })}
          </div>
        </div>

        <div className="bg-white p-5 rounded-xl border border-slate-200 shadow-xs space-y-4">
          <div className="border-b border-slate-100 pb-2.5">
            <h4 className="font-display font-bold text-slate-800 text-xs flex items-center gap-1.5">
              <BarChart3 className="w-4 h-4 text-blue-600" />
              Profissões Principais
            </h4>
          </div>
          <div className="space-y-2.5">
            {topOccupations.length === 0 ? (
              <p className="text-xs text-slate-400 text-center py-8">Sem dados de profissão registados.</p>
            ) : (
              topOccupations.map((occ, i) => {
                const pct = totalMembers > 0 ? Math.round((occ.count / totalMembers) * 100) : 0;
                return (
                  <div key={i} className="flex items-center justify-between p-2 rounded-lg bg-slate-50 border border-slate-100">
                    <p className="text-xs font-bold text-slate-700 truncate">{occ.name}</p>
                    <p className="text-xs font-mono font-extrabold text-blue-700 shrink-0 ml-2">{occ.count} ({pct}%)</p>
                  </div>
                );
              })
            )}
          </div>
        </div>

        <div className="bg-white p-5 rounded-xl border border-slate-200 shadow-xs space-y-4">
          <div className="border-b border-slate-100 pb-2.5">
            <h4 className="font-display font-bold text-slate-800 text-xs flex items-center gap-1.5">
              <ShieldCheck className="w-4 h-4 text-[#D3122A]" />
              Desempenho Real dos Comités
            </h4>
          </div>
          <div className="space-y-2.5">
            {committeeRankings.length === 0 ? (
              <p className="text-xs text-slate-400 text-center py-8">Sem comités com militantes registados.</p>
            ) : (
              committeeRankings.map((comm, idx) => (
                <div key={comm.name} className="p-2.5 rounded-lg border border-slate-100 bg-slate-50/60 flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <h5 className="text-xs font-bold text-slate-800 truncate">{idx + 1}º {comm.name}</h5>
                    <p className="text-[10px] text-slate-500 font-mono">{comm.active}/{comm.total} ativos</p>
                  </div>
                  <div className="text-right shrink-0">
                    <p className="text-xs font-bold font-mono text-slate-800">{comm.score} / 100</p>
                    <span className={`text-[9px] font-bold font-mono ${comm.trend === "Em Alta" ? "text-emerald-600" : comm.trend === "Estável" ? "text-blue-600" : "text-rose-500"}`}>
                      {comm.trend}
                    </span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* LIVE ALERTS & REAL CARD METRICS */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6 bg-white p-6 rounded-xl border border-slate-200 shadow-sm space-y-4">
          <div className="flex justify-between items-center border-b border-slate-100 pb-3">
            <h3 className="font-display font-bold text-slate-800 text-sm flex items-center gap-1.5">
              <AlertTriangle className="w-4.5 h-4.5 text-rose-500" />
              Alertas Operacionais em Tempo Real
            </h3>
            {dynamicAlerts.length > 0 && (
              <button
                onClick={() => setDismissedAlertIds(dynamicAlerts.map(a => a.id))}
                className="text-[10px] font-bold text-slate-400 hover:text-slate-600 cursor-pointer"
              >
                Ocultar Atuais
              </button>
            )}
          </div>

          <div className="space-y-3">
            {dynamicAlerts.length === 0 ? (
              <div className="text-center py-8 text-slate-400 font-mono text-xs">
                Sem alertas operacionais ativos no momento.
              </div>
            ) : (
              dynamicAlerts.map((alt) => (
                <div
                  key={alt.id}
                  className={`p-3.5 rounded-lg border flex items-start gap-3 text-xs ${
                    alt.type === "critical" ? "bg-rose-50/50 border-rose-100 text-rose-950"
                      : alt.type === "warning" ? "bg-amber-50/50 border-amber-100 text-amber-950"
                      : "bg-slate-50/70 border-slate-200 text-slate-900"
                  }`}
                >
                  {alt.type === "info" ? <Bell className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" /> : alt.id === "low-stock" ? <Package className="w-4 h-4 text-amber-600 shrink-0 mt-0.5" /> : <AlertTriangle className="w-4 h-4 text-rose-600 shrink-0 mt-0.5" />}
                  <div className="flex-1">
                    <div className="flex flex-wrap justify-between items-center gap-2">
                      <h4 className="font-bold">{alt.title}</h4>
                      <span className="text-[9px] text-slate-500 font-mono">{alt.meta}</span>
                    </div>
                    <p className="text-slate-600 mt-0.5">{alt.desc}</p>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="lg:col-span-6 bg-white p-6 rounded-xl border border-slate-200 shadow-sm space-y-4">
          <div className="border-b border-slate-100 pb-3">
            <h3 className="font-display font-bold text-slate-800 text-sm flex items-center gap-1.5">
              <CheckSquare className="w-4.5 h-4.5 text-blue-600" />
              Estado Real da Emissão de Cartões
            </h3>
            <p className="text-[10px] text-slate-400 font-mono mt-0.5">Progresso calculado diretamente a partir dos estados de cartão dos militantes</p>
          </div>

          <div className="grid grid-cols-2 gap-4">
            <div className="p-4 bg-slate-50 border border-slate-100 rounded-lg space-y-1">
              <span className="text-[9px] uppercase tracking-wider font-mono text-slate-400 font-bold">Stock de Cartões Virgens</span>
              <p className="text-xl font-extrabold font-mono text-slate-800">{inventory?.blankCards ?? 0} un.</p>
              <p className="text-[10px] font-mono text-slate-500">Impressora: {inventory?.printersStatus || "N/D"}</p>
            </div>
            <div className="p-4 bg-slate-50 border border-slate-100 rounded-lg space-y-1">
              <span className="text-[9px] uppercase tracking-wider font-mono text-slate-400 font-bold">Taxa de Cartões Prontos / Entregues</span>
              <p className="text-xl font-extrabold font-mono text-slate-800">{cardFulfillmentRate}%</p>
              <p className="text-[10px] font-mono text-slate-500">{collectedCount + readyCount} de {totalMembers}</p>
            </div>
          </div>

          <div className="space-y-2 text-xs font-semibold font-mono text-slate-600">
            <div className="flex justify-between items-center bg-slate-50 p-2.5 rounded border border-slate-100">
              <span>Em Impressão / Qualidade</span>
              <span className="text-blue-600 font-bold">{printingCount} cartão(ões)</span>
            </div>
            <div className="flex justify-between items-center bg-slate-50 p-2.5 rounded border border-slate-100">
              <span>Aprovados / Em Expedição</span>
              <span className="text-indigo-600 font-bold">{readyCount} cartão(ões)</span>
            </div>
            <div className="flex justify-between items-center bg-slate-50 p-2.5 rounded border border-slate-100">
              <span>Levantados pelos Militantes</span>
              <span className="text-emerald-600 font-bold">{collectedCount} entrega(s)</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
