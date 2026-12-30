import React, { useState, useEffect } from "react";
import { Member, LearningCourse, PartyEvent } from "../types";
import { getInitials } from "../utils/htmlEscape";
import {
  X, User, Shield, DollarSign, CreditCard, KeyRound, Save,
  CheckCircle2, Eye, EyeOff, Award, Calendar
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

interface AdminMemberModalProps {
  open: boolean;
  mode: "create" | "edit";
  member?: Member | null;
  courses?: LearningCourse[];
  events?: PartyEvent[];
  existingCommittees?: string[];
  onClose: () => void;
  onSave: (data: Partial<Member> & { password?: string }) => Promise<boolean>;
  onWaiveDues?: (id: string) => Promise<boolean>;
  onResetPassword?: (id: string, newPassword: string) => Promise<boolean>;
}

const EMPTY_FORM: Partial<Member> & { password?: string } = {
  fullName: "",
  email: "",
  mobile: "",
  nationalId: "",
  idType: "BI",
  dob: "",
  gender: "Male",
  maritalStatus: "Single",
  placeOfBirth: "Angola",
  occupation: "",
  employer: "",
  education: "",
  address: "",
  photo: "",
  emergencyContact: { name: "", phone: "" },
  membershipNo: "",
  status: "Active",
  role: "member",
  membershipLevel: "Standard",
  category: "General",
  organizationWing: "Militante",
  militancyLevel: "Militante",
  province: "Western Cape",
  municipality: "Cidade do Cabo",
  committee: "Comité do MPLA na Cidade do Cabo",
  branch: "",
  issuingOffice: "Cape Town",
  leadershipRoles: [],
  bio: "",
  skills: [],
  interests: [],
  outstandingBalance: 0,
  duesBalance: 0,
  duesStatus: "Em dia",
  virtualCardStatus: "Active",
  virtualCardBalance: 0,
  physicalCardStatus: "Submitted",
  physicalCardEstDate: "",
  digitalCardIssued: true,
  physicalCardRequested: true,
  canUpdatePhoto: true,
  completedCourses: [],
  registeredEvents: [],
  password: ""
};

export default function AdminMemberModal({
  open,
  mode,
  member,
  courses = [],
  events = [],
  existingCommittees = [],
  onClose,
  onSave,
  onWaiveDues,
  onResetPassword
}: AdminMemberModalProps) {
  const [tab, setTab] = useState<"personal" | "structure" | "finance" | "card" | "security">("personal");
  const [form, setForm] = useState<Partial<Member> & { password?: string }>(EMPTY_FORM);
  const [rolesText, setRolesText] = useState("");
  const [skillsText, setSkillsText] = useState("");
  const [interestsText, setInterestsText] = useState("");
  const [saving, setSaving] = useState(false);

  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [resetError, setResetError] = useState("");
  const [resetSuccess, setResetSuccess] = useState("");
  const [resetLoading, setResetLoading] = useState(false);
  const [waiveLoading, setWaiveLoading] = useState(false);

  useEffect(() => {
    if (!open) return;
    setTab("personal");
    setNewPassword("");
    setConfirmPassword("");
    setResetError("");
    setResetSuccess("");
    if (mode === "edit" && member) {
      setForm({
        ...EMPTY_FORM,
        ...member,
        emergencyContact: {
          name: member.emergencyContact?.name || "",
          phone: member.emergencyContact?.phone || ""
        },
        completedCourses: Array.isArray(member.completedCourses) ? [...member.completedCourses] : [],
        registeredEvents: Array.isArray(member.registeredEvents) ? [...member.registeredEvents] : []
      });
      setRolesText((member.leadershipRoles || []).join(", "));
      setSkillsText((member.skills || []).join(", "));
      setInterestsText((member.interests || []).join(", "));
    } else {
      setForm({ ...EMPTY_FORM, emergencyContact: { name: "", phone: "" } });
      setRolesText("");
      setSkillsText("");
      setInterestsText("");
    }
  }, [open, mode, member]);

  if (!open) return null;

  const committeeSuggestions = Array.from(
    new Set([...KNOWN_COMMITTEES, ...existingCommittees.filter(Boolean)])
  );

  const parseCsvList = (raw: string) =>
    raw
      .split(",")
      .map(s => s.trim())
      .filter(Boolean);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!form.fullName?.trim() || !form.email?.trim()) return;
    setSaving(true);
    const payload: Partial<Member> & { password?: string } = {
      ...form,
      fullName: form.fullName.trim(),
      email: form.email.trim(),
      leadershipRoles: parseCsvList(rolesText),
      skills: parseCsvList(skillsText),
      interests: parseCsvList(interestsText),
      outstandingBalance: Math.max(0, Number(form.outstandingBalance) || 0),
      duesBalance: Math.max(0, Number(form.duesBalance) || 0),
      virtualCardBalance: Math.max(0, Number(form.virtualCardBalance) || 0)
    };
    if (mode === "edit") {
      delete payload.password;
    } else if (!payload.password || payload.password.trim().length < 8) {
      delete payload.password;
    }
    const ok = await onSave(payload);
    setSaving(false);
    if (ok) onClose();
  };

  const handleResetPasswordSubmit = async () => {
    if (!member?.id || !onResetPassword) return;
    setResetError("");
    setResetSuccess("");
    if (newPassword.length < 8) {
      setResetError("A palavra-passe deve ter pelo menos 8 caracteres.");
      return;
    }
    if (newPassword !== confirmPassword) {
      setResetError("As palavras-passe não coincidem.");
      return;
    }
    setResetLoading(true);
    const ok = await onResetPassword(member.id, newPassword);
    setResetLoading(false);
    if (ok) {
      setNewPassword("");
      setConfirmPassword("");
      setResetSuccess("Palavra-passe atualizada com sucesso.");
    } else {
      setResetError("Não foi possível atualizar a palavra-passe.");
    }
  };

  const handleWaive = async () => {
    if (!member?.id || !onWaiveDues) return;
    setWaiveLoading(true);
    const ok = await onWaiveDues(member.id);
    setWaiveLoading(false);
    if (ok) {
      setForm(prev => ({ ...prev, outstandingBalance: 0, duesBalance: 0, duesStatus: "Isento" }));
    }
  };

  const toggleArrayItem = (field: "completedCourses" | "registeredEvents", id: string) => {
    setForm(prev => {
      const current = Array.isArray(prev[field]) ? (prev[field] as string[]) : [];
      const exists = current.includes(id);
      return {
        ...prev,
        [field]: exists ? current.filter(item => item !== id) : [...current, id]
      };
    });
  };

  const tabs = [
    { key: "personal", label: "Dados Pessoais", icon: User },
    { key: "structure", label: "Filiação & Estrutura", icon: Shield },
    { key: "finance", label: "Finanças & Quotas", icon: DollarSign },
    { key: "card", label: "Cartão & Atividade", icon: CreditCard },
    ...(mode === "edit" ? [{ key: "security", label: "Segurança", icon: KeyRound }] : [])
  ] as const;

  const inputClass =
    "w-full px-3 py-2 bg-slate-50 border border-slate-200 rounded-xl text-xs text-slate-800 focus:bg-white focus:ring-1 focus:ring-[#C8102E] outline-none";
  const labelClass =
    "block text-[10px] font-mono font-bold uppercase tracking-wider text-slate-500 mb-1";

  return (
    <div className="fixed inset-0 z-[60] flex items-center justify-center p-4 bg-slate-950/75 backdrop-blur-xs">
      <div className="bg-white rounded-2xl border border-slate-200 shadow-2xl max-w-4xl w-full max-h-[92vh] flex flex-col overflow-hidden">
        {/* Header */}
        <div className="px-6 py-4 bg-slate-900 text-white flex items-center justify-between gap-4 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            {form.photo ? (
              <img src={form.photo} alt={form.fullName || "Militante"} className="w-10 h-10 rounded-full object-cover border border-amber-400 shrink-0" />
            ) : (
              <div className="w-10 h-10 rounded-full bg-[#C8102E] text-white font-bold text-xs flex items-center justify-center border border-amber-400 shrink-0">
                {getInitials(form.fullName || "NM")}
              </div>
            )}
            <div className="min-w-0">
              <h3 className="font-display font-bold text-sm truncate">
                {mode === "create" ? "Registar Novo Militante" : `Controlo Total: ${member?.fullName}`}
              </h3>
              <p className="text-[10px] font-mono text-slate-400 truncate">
                {mode === "create"
                  ? "Adição direta pelo Super Admin com persistência imediata"
                  : `${member?.membershipNo} • ${member?.email} • Estado: ${member?.status}`}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Sub Tabs */}
        <div className="px-6 pt-3 border-b border-slate-200 bg-slate-50 flex flex-wrap gap-1.5 shrink-0">
          {tabs.map(t => (
            <button
              key={t.key}
              type="button"
              onClick={() => setTab(t.key as any)}
              className={`px-3.5 py-2 rounded-t-xl text-xs font-bold flex items-center gap-1.5 border-b-2 transition cursor-pointer ${
                tab === t.key
                  ? "bg-white border-[#C8102E] text-[#C8102E]"
                  : "border-transparent text-slate-500 hover:text-slate-800"
              }`}
            >
              <t.icon className="w-3.5 h-3.5" />
              {t.label}
            </button>
          ))}
        </div>

        {/* Form Content */}
        <form onSubmit={handleSubmit} className="flex flex-col flex-1 overflow-hidden">
          <div className="flex-1 overflow-y-auto p-6 space-y-5">
            {tab === "personal" && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="md:col-span-2">
                  <label className={labelClass}>Nome Completo *</label>
                  <input
                    required
                    type="text"
                    value={form.fullName || ""}
                    onChange={e => setForm({ ...form, fullName: e.target.value })}
                    className={inputClass}
                  />
                </div>
                <div>
                  <label className={labelClass}>E-mail *</label>
                  <input
                    required
                    type="email"
                    value={form.email || ""}
                    onChange={e => setForm({ ...form, email: e.target.value })}
                    className={inputClass}
                  />
                </div>
                <div>
                  <label className={labelClass}>Telemóvel</label>
                  <input
                    type="text"
                    value={form.mobile || ""}
                    onChange={e => setForm({ ...form, mobile: e.target.value })}
                    className={inputClass}
                  />
                </div>
                <div>
                  <label className={labelClass}>Tipo de Documento</label>
                  <select
                    value={form.idType || "BI"}
                    onChange={e => setForm({ ...form, idType: e.target.value as "BI" | "Passport" })}
                    className={inputClass}
                  >
                    <option value="BI">Bilhete de Identidade (BI)</option>
                    <option value="Passport">Passaporte</option>
                  </select>
                </div>
                <div>
                  <label className={labelClass}>Nº Documento (BI / Passaporte)</label>
                  <input
                    type="text"
                    value={form.nationalId || ""}
                    onChange={e => setForm({ ...form, nationalId: e.target.value })}
                    className={`${inputClass} font-mono`}
                  />
                </div>
                <div>
                  <label className={labelClass}>Data de Nascimento</label>
                  <input
                    type="date"
                    value={form.dob ? String(form.dob).slice(0, 10) : ""}
                    onChange={e => setForm({ ...form, dob: e.target.value })}
                    className={inputClass}
                  />
                </div>
                <div>
                  <label className={labelClass}>Género</label>
                  <select
                    value={form.gender || "Male"}
                    onChange={e => setForm({ ...form, gender: e.target.value as Member["gender"] })}
                    className={inputClass}
                  >
                    <option value="Male">Masculino</option>
                    <option value="Female">Feminino</option>
                    <option value="Other">Outro</option>
                  </select>
                </div>
                <div>
                  <label className={labelClass}>Estado Civil</label>
                  <select
                    value={form.maritalStatus || "Single"}
                    onChange={e => setForm({ ...form, maritalStatus: e.target.value as Member["maritalStatus"] })}
                    className={inputClass}
                  >
                    <option value="Single">Solteiro(a)</option>
                    <option value="Married">Casado(a)</option>
                    <option value="Divorced">Divorciado(a)</option>
                    <option value="Widowed">Viúvo(a)</option>
                  </select>
                </div>
                <div>
                  <label className={labelClass}>Naturalidade</label>
                  <input
                    type="text"
                    value={form.placeOfBirth || ""}
                    onChange={e => setForm({ ...form, placeOfBirth: e.target.value })}
                    className={inputClass}
                  />
                </div>
                <div>
                  <label className={labelClass}>Profissão</label>
                  <input
                    type="text"
                    value={form.occupation || ""}
                    onChange={e => setForm({ ...form, occupation: e.target.value })}
                    className={inputClass}
                  />
                </div>
                <div>
                  <label className={labelClass}>Entidade Empregadora</label>
                  <input
                    type="text"
                    value={form.employer || ""}
                    onChange={e => setForm({ ...form, employer: e.target.value })}
                    className={inputClass}
                  />
                </div>
                <div>
                  <label className={labelClass}>Escolaridade / Formação</label>
                  <input
                    type="text"
                    value={form.education || ""}
                    onChange={e => setForm({ ...form, education: e.target.value })}
                    className={inputClass}
                  />
                </div>
                <div>
                  <label className={labelClass}>URL da Fotografia</label>
                  <input
                    type="text"
                    value={form.photo || ""}
                    onChange={e => setForm({ ...form, photo: e.target.value })}
                    placeholder="https://..."
                    className={`${inputClass} font-mono`}
                  />
                </div>
                <div className="md:col-span-2">
                  <label className={labelClass}>Morada / Endereço</label>
                  <input
                    type="text"
                    value={form.address || ""}
                    onChange={e => setForm({ ...form, address: e.target.value })}
                    className={inputClass}
                  />
                </div>
                <div>
                  <label className={labelClass}>Contacto de Emergência (Nome)</label>
                  <input
                    type="text"
                    value={form.emergencyContact?.name || ""}
                    onChange={e => setForm({ ...form, emergencyContact: { name: e.target.value, phone: form.emergencyContact?.phone || "" } })}
                    className={inputClass}
                  />
                </div>
                <div>
                  <label className={labelClass}>Contacto de Emergência (Telefone)</label>
                  <input
                    type="text"
                    value={form.emergencyContact?.phone || ""}
                    onChange={e => setForm({ ...form, emergencyContact: { name: form.emergencyContact?.name || "", phone: e.target.value } })}
                    className={inputClass}
                  />
                </div>
                {mode === "create" && (
                  <div className="md:col-span-2 pt-2 border-t border-slate-100">
                    <label className={labelClass}>Palavra-passe Inicial (opcional, mín. 8 caracteres)</label>
                    <input
                      type="password"
                      value={form.password || ""}
                      onChange={e => setForm({ ...form, password: e.target.value })}
                      placeholder="Deixe em branco para definir mais tarde"
                      className={inputClass}
                    />
                  </div>
                )}
              </div>
            )}

            {tab === "structure" && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className={labelClass}>Nº de Militante</label>
                  <input
                    type="text"
                    value={form.membershipNo || ""}
                    onChange={e => setForm({ ...form, membershipNo: e.target.value })}
                    placeholder="Gerado automaticamente se vazio"
                    className={`${inputClass} font-mono`}
                  />
                </div>
                <div>
                  <label className={labelClass}>Estado da Filiação</label>
                  <select
                    value={form.status || "Active"}
                    onChange={e => setForm({ ...form, status: e.target.value as Member["status"] })}
                    className={inputClass}
                  >
                    <option value="Active">Ativo</option>
                    <option value="Pending Verification">Verificação Pendente</option>
                    <option value="Suspended">Suspenso</option>
                    <option value="Inactive">Inativo</option>
                  </select>
                </div>
                <div>
                  <label className={labelClass}>Privilégio / Função de Sistema</label>
                  <select
                    value={form.role || "member"}
                    onChange={e => setForm({ ...form, role: e.target.value as "member" | "admin" })}
                    className={inputClass}
                  >
                    <option value="member">Militante (Acesso Padrão)</option>
                    <option value="admin">Administrador</option>
                  </select>
                </div>
                <div>
                  <label className={labelClass}>Nível de Filiação</label>
                  <select
                    value={form.membershipLevel || "Standard"}
                    onChange={e => setForm({ ...form, membershipLevel: e.target.value as Member["membershipLevel"] })}
                    className={inputClass}
                  >
                    <option value="Standard">Standard</option>
                    <option value="Silver">Silver</option>
                    <option value="Gold">Gold</option>
                    <option value="Platinum">Platinum</option>
                    <option value="Committee">Committee</option>
                  </select>
                </div>
                <div>
                  <label className={labelClass}>Categoria</label>
                  <select
                    value={form.category || "General"}
                    onChange={e => setForm({ ...form, category: e.target.value as Member["category"] })}
                    className={inputClass}
                  >
                    <option value="General">Geral</option>
                    <option value="Youth">Juventude</option>
                    <option value="Senior">Sénior</option>
                    <option value="Associate">Associado</option>
                  </select>
                </div>
                <div>
                  <label className={labelClass}>Organização / Ala</label>
                  <select
                    value={form.organizationWing || "Militante"}
                    onChange={e => setForm({ ...form, organizationWing: e.target.value as Member["organizationWing"] })}
                    className={inputClass}
                  >
                    <option value="Militante">MPLA (Militante)</option>
                    <option value="JMPLA">JMPLA</option>
                    <option value="OMA">OMA</option>
                  </select>
                </div>
                <div>
                  <label className={labelClass}>Nível de Militância</label>
                  <input
                    type="text"
                    value={form.militancyLevel || ""}
                    onChange={e => setForm({ ...form, militancyLevel: e.target.value })}
                    className={inputClass}
                  />
                </div>
                <div>
                  <label className={labelClass}>Província / País</label>
                  <input
                    type="text"
                    value={form.province || ""}
                    onChange={e => setForm({ ...form, province: e.target.value })}
                    className={inputClass}
                  />
                </div>
                <div>
                  <label className={labelClass}>Município / Cidade</label>
                  <input
                    type="text"
                    value={form.municipality || ""}
                    onChange={e => setForm({ ...form, municipality: e.target.value })}
                    className={inputClass}
                  />
                </div>
                <div>
                  <label className={labelClass}>Comité</label>
                  <input
                    type="text"
                    list="mpla-committee-options"
                    value={form.committee || ""}
                    onChange={e => setForm({ ...form, committee: e.target.value })}
                    className={inputClass}
                  />
                  <datalist id="mpla-committee-options">
                    {committeeSuggestions.map(c => (
                      <option key={c} value={c} />
                    ))}
                  </datalist>
                </div>
                <div>
                  <label className={labelClass}>Célula / Núcleo (Branch)</label>
                  <input
                    type="text"
                    value={form.branch || ""}
                    onChange={e => setForm({ ...form, branch: e.target.value })}
                    className={inputClass}
                  />
                </div>
                <div>
                  <label className={labelClass}>Posto Emissor</label>
                  <input
                    type="text"
                    value={form.issuingOffice || ""}
                    onChange={e => setForm({ ...form, issuingOffice: e.target.value })}
                    className={inputClass}
                  />
                </div>
                <div className="md:col-span-2">
                  <label className={labelClass}>Cargos de Direção (separados por vírgula)</label>
                  <input
                    type="text"
                    value={rolesText}
                    onChange={e => setRolesText(e.target.value)}
                    placeholder="Ex: Secretário Adjunto, Coordenador de Mobilização"
                    className={inputClass}
                  />
                </div>
                <div className="md:col-span-2">
                  <label className={labelClass}>Biografia</label>
                  <textarea
                    rows={3}
                    value={form.bio || ""}
                    onChange={e => setForm({ ...form, bio: e.target.value })}
                    className={inputClass}
                  />
                </div>
                <div>
                  <label className={labelClass}>Competências (separadas por vírgula)</label>
                  <input
                    type="text"
                    value={skillsText}
                    onChange={e => setSkillsText(e.target.value)}
                    className={inputClass}
                  />
                </div>
                <div>
                  <label className={labelClass}>Interesses (separados por vírgula)</label>
                  <input
                    type="text"
                    value={interestsText}
                    onChange={e => setInterestsText(e.target.value)}
                    className={inputClass}
                  />
                </div>
              </div>
            )}

            {tab === "finance" && (
              <div className="space-y-5">
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  <div>
                    <label className={labelClass}>Saldo de Quotas em Atraso (ZAR)</label>
                    <input
                      type="number"
                      min={0}
                      step="0.01"
                      value={form.outstandingBalance ?? 0}
                      onChange={e => setForm({ ...form, outstandingBalance: Number(e.target.value) })}
                      className={`${inputClass} font-mono font-bold`}
                    />
                  </div>
                  <div>
                    <label className={labelClass}>Saldo de Quotas (duesBalance)</label>
                    <input
                      type="number"
                      min={0}
                      step="0.01"
                      value={form.duesBalance ?? 0}
                      onChange={e => setForm({ ...form, duesBalance: Number(e.target.value) })}
                      className={`${inputClass} font-mono`}
                    />
                  </div>
                  <div>
                    <label className={labelClass}>Estado de Quotas</label>
                    <input
                      type="text"
                      value={form.duesStatus || ""}
                      onChange={e => setForm({ ...form, duesStatus: e.target.value })}
                      className={inputClass}
                    />
                  </div>
                  <div>
                    <label className={labelClass}>Estado do Cartão Virtual</label>
                    <select
                      value={form.virtualCardStatus || "Active"}
                      onChange={e => setForm({ ...form, virtualCardStatus: e.target.value as "Active" | "Blocked" })}
                      className={inputClass}
                    >
                      <option value="Active">Ativo</option>
                      <option value="Blocked">Bloqueado</option>
                    </select>
                  </div>
                  <div>
                    <label className={labelClass}>Saldo do Cartão Virtual (ZAR)</label>
                    <input
                      type="number"
                      min={0}
                      step="0.01"
                      value={form.virtualCardBalance ?? 0}
                      onChange={e => setForm({ ...form, virtualCardBalance: Number(e.target.value) })}
                      className={`${inputClass} font-mono`}
                    />
                  </div>
                  {mode === "edit" && onWaiveDues && (
                    <div className="flex items-end">
                      <button
                        type="button"
                        onClick={handleWaive}
                        disabled={waiveLoading}
                        className="w-full py-2 px-3 bg-emerald-600 hover:bg-emerald-700 text-white rounded-xl text-xs font-bold transition cursor-pointer disabled:opacity-50"
                      >
                        {waiveLoading ? "A isentar..." : "Isentar Quotas (Zerar Saldo)"}
                      </button>
                    </div>
                  )}
                </div>

                {mode === "edit" && (
                  <div className="pt-4 border-t border-slate-100 space-y-2">
                    <h4 className={labelClass}>Histórico de Pagamentos do Militante</h4>
                    {member?.paymentHistory && member.paymentHistory.length > 0 ? (
                      <div className="border border-slate-200 rounded-xl overflow-hidden">
                        <table className="w-full text-left text-xs">
                          <thead className="bg-slate-50 border-b border-slate-200 text-[10px] font-mono uppercase text-slate-500">
                            <tr>
                              <th className="p-2.5">Data</th>
                              <th className="p-2.5">Finalidade</th>
                              <th className="p-2.5 text-right">Valor</th>
                              <th className="p-2.5 text-center">Estado</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-100">
                            {member.paymentHistory.map((p) => (
                              <tr key={p.id}>
                                <td className="p-2.5 font-mono text-slate-600">{p.date}</td>
                                <td className="p-2.5 text-slate-800">{p.purpose}</td>
                                <td className="p-2.5 text-right font-mono font-bold">R {p.amount}</td>
                                <td className="p-2.5 text-center">
                                  <span className="px-2 py-0.5 bg-slate-100 rounded text-[10px] font-mono font-bold">{p.status}</span>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <p className="text-xs text-slate-400 italic bg-slate-50 p-4 rounded-xl border border-dashed border-slate-200">
                        Nenhum pagamento registado para este militante.
                      </p>
                    )}
                  </div>
                )}
              </div>
            )}

            {tab === "card" && (
              <div className="space-y-5">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div>
                    <label className={labelClass}>Estado do Cartão Físico</label>
                    <select
                      value={form.physicalCardStatus || "Submitted"}
                      onChange={e => setForm({ ...form, physicalCardStatus: e.target.value as Member["physicalCardStatus"] })}
                      className={inputClass}
                    >
                      <option value="Submitted">Submetido</option>
                      <option value="Verification">Em Verificação</option>
                      <option value="Approved">Aprovado</option>
                      <option value="Printing">Em Impressão</option>
                      <option value="Quality Check">Controlo de Qualidade</option>
                      <option value="Ready for Dispatch">Pronto para Envio</option>
                      <option value="In Transit">Em Trânsito</option>
                      <option value="Available for Collection">Disponível p/ Levantamento</option>
                      <option value="Collected">Levantado</option>
                    </select>
                  </div>
                  <div>
                    <label className={labelClass}>Previsão de Entrega</label>
                    <input
                      type="date"
                      value={form.physicalCardEstDate ? String(form.physicalCardEstDate).slice(0, 10) : ""}
                      onChange={e => setForm({ ...form, physicalCardEstDate: e.target.value })}
                      className={inputClass}
                    />
                  </div>
                </div>

                <div className="flex flex-wrap gap-4 text-xs">
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={Boolean(form.digitalCardIssued)}
                      onChange={e => setForm({ ...form, digitalCardIssued: e.target.checked })}
                    />
                    <span className="font-semibold text-slate-700">Cartão Digital Emitido</span>
                  </label>
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={Boolean(form.physicalCardRequested)}
                      onChange={e => setForm({ ...form, physicalCardRequested: e.target.checked })}
                    />
                    <span className="font-semibold text-slate-700">Cartão Físico Solicitado</span>
                  </label>
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={form.canUpdatePhoto !== false}
                      onChange={e => setForm({ ...form, canUpdatePhoto: e.target.checked })}
                    />
                    <span className="font-semibold text-slate-700">Permitir Atualizar Fotografia</span>
                  </label>
                </div>

                {courses.length > 0 && (
                  <div className="pt-4 border-t border-slate-100 space-y-2">
                    <h4 className={`${labelClass} flex items-center gap-1.5`}>
                      <Award className="w-3.5 h-3.5 text-[#C8102E]" /> Formações Concluídas
                    </h4>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                      {courses.map(c => (
                        <label key={c.id} className="flex items-center gap-2 p-2.5 bg-slate-50 border border-slate-200 rounded-xl text-xs cursor-pointer hover:bg-slate-100">
                          <input
                            type="checkbox"
                            checked={(form.completedCourses || []).includes(c.id)}
                            onChange={() => toggleArrayItem("completedCourses", c.id)}
                          />
                          <span className="font-medium text-slate-700 truncate">{c.title}</span>
                        </label>
                      ))}
                    </div>
                  </div>
                )}

                {events.length > 0 && (
                  <div className="pt-4 border-t border-slate-100 space-y-2">
                    <h4 className={`${labelClass} flex items-center gap-1.5`}>
                      <Calendar className="w-3.5 h-3.5 text-[#C8102E]" /> Eventos Registados
                    </h4>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                      {events.map(ev => (
                        <label key={ev.id} className="flex items-center gap-2 p-2.5 bg-slate-50 border border-slate-200 rounded-xl text-xs cursor-pointer hover:bg-slate-100">
                          <input
                            type="checkbox"
                            checked={(form.registeredEvents || []).includes(ev.id)}
                            onChange={() => toggleArrayItem("registeredEvents", ev.id)}
                          />
                          <span className="font-medium text-slate-700 truncate">{ev.title}</span>
                        </label>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}

            {tab === "security" && mode === "edit" && (
              <div className="space-y-4 max-w-md">
                <div className="p-4 bg-amber-50 border border-amber-200 rounded-xl text-xs text-amber-900">
                  Redefina a palavra-passe deste militante diretamente. A nova palavra-passe será encriptada e guardada imediatamente.
                </div>

                <div>
                  <label className={labelClass}>Nova Palavra-passe</label>
                  <div className="relative">
                    <input
                      type={showPassword ? "text" : "password"}
                      value={newPassword}
                      onChange={e => setNewPassword(e.target.value)}
                      placeholder="Mínimo de 8 caracteres"
                      className={`${inputClass} pr-10`}
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword(v => !v)}
                      className="absolute right-2.5 top-2 text-slate-400 hover:text-slate-600 cursor-pointer"
                    >
                      {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                </div>

                <div>
                  <label className={labelClass}>Confirmar Nova Palavra-passe</label>
                  <input
                    type={showPassword ? "text" : "password"}
                    value={confirmPassword}
                    onChange={e => setConfirmPassword(e.target.value)}
                    placeholder="Repita a nova palavra-passe"
                    className={inputClass}
                  />
                </div>

                {resetError && (
                  <p className="text-xs font-semibold text-rose-600">{resetError}</p>
                )}
                {resetSuccess && (
                  <p className="text-xs font-semibold text-emerald-600 flex items-center gap-1.5">
                    <CheckCircle2 className="w-4 h-4" /> {resetSuccess}
                  </p>
                )}

                <button
                  type="button"
                  onClick={handleResetPasswordSubmit}
                  disabled={resetLoading || !newPassword}
                  className="px-4 py-2.5 bg-slate-900 hover:bg-slate-800 disabled:opacity-50 text-white rounded-xl text-xs font-bold transition cursor-pointer flex items-center gap-2"
                >
                  <KeyRound className="w-4 h-4" />
                  {resetLoading ? "A redefinir..." : "Redefinir Palavra-passe"}
                </button>
              </div>
            )}
          </div>

          {/* Footer */}
          <div className="px-6 py-4 bg-slate-50 border-t border-slate-200 flex items-center justify-between gap-3 shrink-0">
            <span className="text-[11px] text-slate-500">
              {mode === "create" ? "Os campos com * são obrigatórios." : "Todas as alterações ficam registadas na auditoria."}
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={onClose}
                className="px-4 py-2 bg-white border border-slate-200 hover:bg-slate-100 text-slate-700 rounded-xl text-xs font-bold transition cursor-pointer"
              >
                Cancelar
              </button>
              <button
                type="submit"
                disabled={saving}
                className="px-5 py-2 bg-[#C8102E] hover:bg-[#a60c24] disabled:opacity-50 text-white rounded-xl text-xs font-bold transition flex items-center gap-1.5 cursor-pointer shadow-xs"
              >
                <Save className="w-4 h-4" />
                {saving ? "A guardar..." : mode === "create" ? "Criar Militante" : "Guardar Alterações"}
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}
