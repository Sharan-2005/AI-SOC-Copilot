import React, { useState, useEffect } from 'react';
import { BookOpen, RefreshCw, Radio, ExternalLink, Search } from 'lucide-react';
import { fetchDetectionRules } from '../services/api';
import SeverityBadge from '../components/SeverityBadge';
import LoadingSpinner from '../components/LoadingSpinner';
import ErrorMessage from '../components/ErrorMessage';
import EmptyState from '../components/EmptyState';

export default function DetectionRulesPage() {
  const [rules, setRules] = useState([]);
  const [search, setSearch] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const loadRules = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchDetectionRules();
      setRules(data || []);
    } catch (err) {
      setError(err.message || 'Failed to load detection rules');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadRules();
  }, []);

  const categories = Array.from(new Set(rules.map((r) => r.category).filter(Boolean)));

  const filteredRules = rules.filter((r) => {
    const q = search.toLowerCase();
    const matchesSearch =
      !q ||
      r.rule_id.toLowerCase().includes(q) ||
      (r.backend_rule_id && r.backend_rule_id.toLowerCase().includes(q)) ||
      r.name.toLowerCase().includes(q) ||
      (r.description && r.description.toLowerCase().includes(q)) ||
      (r.condition && r.condition.toLowerCase().includes(q));
    const matchesCategory = !categoryFilter || r.category === categoryFilter;
    return matchesSearch && matchesCategory;
  });

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white tracking-wide flex items-center gap-2">
            <BookOpen className="w-5 h-5 text-cyan-400" />
            Detection Rules Registry
          </h2>
          <p className="text-xs text-slate-400 font-mono mt-0.5">
            Authoritative deterministic rules evaluated by the backend engine ({rules.length} active rules).
          </p>
        </div>

        <button
          onClick={loadRules}
          className="inline-flex items-center space-x-2 px-3 py-1.5 rounded-lg bg-gray-900 hover:bg-gray-800 border border-gray-800 text-cyan-400 text-xs font-mono transition self-start sm:self-auto"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      {/* Filters */}
      <div className="p-4 rounded-xl soc-glass border border-gray-800 flex flex-col sm:flex-row gap-3 justify-between items-stretch sm:items-center">
        <div className="relative flex-1 max-w-md">
          <input
            type="text"
            placeholder="Search rule ID, name, or condition..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full bg-black/50 border border-gray-700/80 rounded-lg pl-9 pr-4 py-2 text-xs font-mono text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500"
          />
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
        </div>

        <div className="flex items-center space-x-2 text-xs font-mono">
          <span className="text-slate-400">Category:</span>
          <select
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            className="bg-black/50 border border-gray-700/80 rounded-lg px-2.5 py-1.5 text-slate-200 focus:outline-none focus:border-cyan-500"
          >
            <option value="">ALL</option>
            {categories.map((cat) => (
              <option key={cat} value={cat}>
                {cat}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Rules Table */}
      <div className="rounded-xl soc-glass border border-gray-800 overflow-hidden">
        {loading ? (
          <LoadingSpinner message="Loading authoritative detection rules..." />
        ) : error ? (
          <ErrorMessage message={error} onRetry={loadRules} />
        ) : filteredRules.length === 0 ? (
          <EmptyState
            title="No rules match query"
            description="Adjust your search term or category filter."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="border-b border-gray-800 bg-gray-900/50 text-slate-400 uppercase text-[10px]">
                <tr>
                  <th className="py-3 px-4">Rule ID</th>
                  <th className="py-3 px-4">Rule Name &amp; Description</th>
                  <th className="py-3 px-4">Detection Condition</th>
                  <th className="py-3 px-4">Category</th>
                  <th className="py-3 px-4">Severity</th>
                  <th className="py-3 px-4">Data Source</th>
                  <th className="py-3 px-4">MITRE Mapping</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-800/60 text-slate-300">
                {filteredRules.map((rule) => {
                  const isIcmp = rule.rule_id === 'RULE_06' || rule.rule_id === 'RULE_07';
                  const hasMitreId = rule.mitre_id && rule.mitre_id.startsWith('T');
                  return (
                    <tr key={rule.rule_id} className="hover:bg-gray-800/30 transition align-top">
                      <td className="py-3.5 px-4 whitespace-nowrap">
                        <span
                          className={`px-2 py-0.5 rounded text-[11px] font-bold border ${
                            isIcmp
                              ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40'
                              : 'bg-gray-900 text-slate-300 border-gray-700'
                          }`}
                        >
                          {rule.rule_id}
                        </span>
                        {rule.backend_rule_id && (
                          <div className="text-[10px] text-slate-500 mt-1">
                            {rule.backend_rule_id}
                          </div>
                        )}
                      </td>
                      <td className="py-3.5 px-4 min-w-[220px] max-w-xs">
                        <div className="font-semibold text-white">{rule.name}</div>
                        <p className="text-[11px] text-slate-400 mt-1 leading-relaxed">
                          {rule.description}
                        </p>
                      </td>
                      <td className="py-3.5 px-4 min-w-[220px] max-w-sm text-[11px] text-slate-300 leading-relaxed">
                        {rule.condition || rule.description}
                      </td>
                      <td className="py-3.5 px-4 whitespace-nowrap">
                        <span className="px-2 py-0.5 rounded bg-gray-900/80 border border-gray-800 text-[11px]">
                          {rule.category}
                        </span>
                      </td>
                      <td className="py-3.5 px-4 whitespace-nowrap">
                        <SeverityBadge severity={rule.severity} />
                      </td>
                      <td className="py-3.5 px-4 whitespace-nowrap">
                        <span className="flex items-center gap-1.5">
                          {isIcmp && <Radio className="w-3 h-3 text-cyan-400" />}
                          <span>{rule.source}</span>
                        </span>
                      </td>
                      <td className="py-3.5 px-4 whitespace-nowrap">
                        {hasMitreId ? (
                          <a
                            href={`https://attack.mitre.org/techniques/${rule.mitre_id}/`}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center space-x-1 text-cyan-400 hover:text-cyan-300 font-bold"
                          >
                            <span>
                              {rule.mitre_id} — {rule.mitre_name}
                            </span>
                            <ExternalLink className="w-3 h-3" />
                          </a>
                        ) : (
                          <span className="text-[11px] text-slate-400 italic">
                            {rule.mitre_id}
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
