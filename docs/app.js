// MCP Security Vulnerability & Server Directory Explorer Application

(function () {
  // State
  let catalogIndex = [];
  let filteredServers = [];
  let allAdvisories = [];
  let filteredAdvisories = [];

  let activeTab = "directory"; // "directory" | "advisories" | "audit"

  // Directory Filters
  let activeVulnFilter = "ALL"; // "ALL" | "VULNERABLE" | "SAFE"
  let activeRiskFilter = "ALL"; // "ALL" | "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
  let activeProtocolTrust = "ALL"; // "ALL" | "LOW" | "MEDIUM" | "HIGH"
  let activeSupplyChain = "ALL"; // "ALL" | "CLEAN" | "VULNERABLE" | "OFFLINE"
  let activeDirectoryEco = "ALL";
  let activePatchFilter = "ALL";
  let directorySearchQuery = "";

  let visibleCardsCount = 0;
  const BATCH_SIZE = 48;
  let intersectionObserver = null;

  let selectedServers = new Set();
  let expandedToolServers = new Set();

  // Advisory Filters
  let activeAdvisorySeverity = "ALL";
  let activeAdvisoryEco = "ALL";
  let advisorySearchQuery = "";

  // Audit state
  let lastAuditResults = [];
  let lastRemediatedConfig = null;
  let lastAuditStats = { total: 0, safe: 0, vuln: 0, advisories: 0 };

  // Shard Cache
  const shardCache = new Map();
  let currentInspectedServer = null;
  let currentInspectedVersion = null;

  // DOM Elements
  const el = {
    // Top Stats
    statTotalServers: document.getElementById("stat-total-servers"),
    statVulnServers: document.getElementById("stat-vuln-servers"),
    statSafeServers: document.getElementById("stat-safe-servers"),
    statTotalAdvisories: document.getElementById("stat-total-advisories"),

    // Tabs
    tabDirectory: document.getElementById("tab-directory"),
    tabAdvisories: document.getElementById("tab-advisories"),
    tabAudit: document.getElementById("tab-audit"),
    viewDirectory: document.getElementById("directory-view"),
    viewAdvisories: document.getElementById("advisories-view"),
    viewAudit: document.getElementById("audit-view"),

    // Audit Controls
    auditZone: document.getElementById("config-audit-zone"),
    auditFileInput: document.getElementById("audit-file-input"),
    auditResultsContainer: document.getElementById("audit-results-container"),
    auditTotalServers: document.getElementById("audit-total-servers"),
    auditSafeServers: document.getElementById("audit-safe-servers"),
    auditVulnServers: document.getElementById("audit-vuln-servers"),
    auditServerList: document.getElementById("audit-server-list"),
    auditRemediationPanel: document.getElementById("audit-remediation-panel"),
    auditBtnCopyRemediated: document.getElementById("btn-copy-remediated"),
    auditBtnDownloadConfig: document.getElementById("btn-download-config"),
    auditBtnExportReportMd: document.getElementById("btn-export-report-md"),
    auditExportToast: document.getElementById("audit-export-toast"),
    auditExportPreview: document.getElementById("audit-export-preview"),

    // Directory Controls
    directorySearchInput: document.getElementById("directory-search-input"),
    vulnStatusChips: document.getElementById("vuln-status-chips"),
    riskTierChips: document.getElementById("risk-tier-chips"),
    directoryEcoChips: document.getElementById("directory-eco-chips"),
    directoryResultsCount: document.getElementById("directory-results-count"),
    serversContainer: document.getElementById("servers-container"),

    // Advisory Controls
    advisorySearchInput: document.getElementById("advisory-search-input"),
    advisorySeverityChips: document.getElementById("advisory-severity-chips"),
    advisoryEcoChips: document.getElementById("advisory-eco-chips"),
    filterToolsOnly: document.getElementById("filterToolsOnly"),
    sortSelect: document.getElementById("sort-select"),
    advisoriesResultsCount: document.getElementById("advisories-results-count"),
    advisoriesContainer: document.getElementById("advisories-container"),

    // Server Deep-Dive Modal
    serverModal: document.getElementById("server-modal"),
    serverModalClose: document.getElementById("server-modal-close"),
    modalServerTitle: document.getElementById("modal-server-title"),
    modalServerPkg: document.getElementById("modal-server-pkg"),
    modalServerRisk: document.getElementById("modal-server-risk"),
    modalServerStatus: document.getElementById("modal-server-status"),
    modalServerDestructive: document.getElementById("modal-server-destructive"),
    modalServerEco: document.getElementById("modal-server-eco"),
    modalServerLicense: document.getElementById("modal-server-license"),
    modalServerAuthor: document.getElementById("modal-server-author"),
    modalServerRepo: document.getElementById("modal-server-repo"),
    modalServerHomepage: document.getElementById("modal-server-homepage"),
    modalSecurityComment: document.getElementById("modal-security-comment"),
    modalVersionPills: document.getElementById("modal-version-pills"),
    selectedVersionLabel: document.getElementById("selected-version-label"),
    selectedVersionBadge: document.getElementById("selected-version-badge"),
    selectedVersionVulnContainer: document.getElementById("selected-version-vuln-container"),
    modalCanonicalHash: document.getElementById("modal-canonical-hash"),
    toolsCountLabel: document.getElementById("tools-count-label"),
    modalToolsContainer: document.getElementById("modal-tools-container"),
    exporterPinnedVersion: document.getElementById("exporter-pinned-version"),
    exportToast: document.getElementById("export-toast"),
    exportPreview: document.getElementById("export-preview"),
    
    // Comparator Toolbar
    versionComparatorToolbar: document.getElementById("version-comparator-toolbar"),
    compareBaseSelect: document.getElementById("compare-base-select"),
    currentCompareVersion: document.getElementById("current-compare-version"),
    diffSummaryRow: document.getElementById("diff-summary-row"),

    // Advisory Modal
    advisoryModal: document.getElementById("advisory-modal"),
    advisoryModalClose: document.getElementById("modal-close"),
    modalId: document.getElementById("modal-id"),
    modalSeverity: document.getElementById("modal-severity"),
    modalBody: document.getElementById("modal-body"),
    modalExternalLink: document.getElementById("modal-external-link"),
  };

  window.toggleToolsExpand = async function(serverName) {
    if (expandedToolServers.has(serverName)) {
      expandedToolServers.delete(serverName);
    } else {
      expandedToolServers.add(serverName);
    }
    renderDirectoryCards();
  };

  window.handleAuditText = handleAuditText;

  function parseUrlParams() {
    const params = new URLSearchParams(window.location.search);
    if (!params.has('tab') && !params.has('q') && !params.has('status') && !params.has('risk') && !params.has('eco') && !params.has('tools_only') && !params.has('sort')) return;

    // Tab
    const tabParam = params.get('tab');
    if (tabParam) switchTab(tabParam, false);
    
    // Search
    const qParam = params.get('q');
    if (qParam !== null) {
      if (activeTab === 'directory' && el.directorySearchInput) el.directorySearchInput.value = qParam;
      else if (activeTab === 'advisories' && el.advisorySearchInput) el.advisorySearchInput.value = qParam;
    }
    
    // Filters
    const statusParam = params.get('status');
    if (statusParam) {
      activeVulnFilter = statusParam;
      updateChips(el.vulnChips, statusParam, "vuln");
    }
    const riskParam = params.get('risk');
    if (riskParam) {
      activeRiskFilter = riskParam;
      updateChips(el.riskChips, riskParam, "risk");
    }
    const ecoParam = params.get('eco');
    if (ecoParam) {
      activeDirectoryEco = ecoParam;
      updateChips(el.directoryEcoChips, ecoParam, "eco");
    }
    const toolsOnlyParam = params.get('tools_only');
    if (toolsOnlyParam && el.filterToolsOnly) {
      el.filterToolsOnly.checked = toolsOnlyParam === '1';
    }
    
    // Sort
    const sortParam = params.get('sort');
    if (sortParam && el.sortSelect) {
      el.sortSelect.value = sortParam;
    }
  }

  function syncToUrl(push = false) {
    const url = new URL(window.location);
    
    url.searchParams.set('tab', activeTab);
    
    const query = activeTab === 'directory' 
      ? (el.directorySearchInput ? el.directorySearchInput.value : "") 
      : (el.advisorySearchInput ? el.advisorySearchInput.value : "");
    if (query) url.searchParams.set('q', query);
    else url.searchParams.delete('q');
    
    if (activeTab === 'directory') {
      if (activeVulnFilter !== 'ALL') url.searchParams.set('status', activeVulnFilter);
      else url.searchParams.delete('status');
      
      if (activeRiskFilter !== 'ALL') url.searchParams.set('risk', activeRiskFilter);
      else url.searchParams.delete('risk');
      
      if (activeDirectoryEco !== 'ALL') url.searchParams.set('eco', activeDirectoryEco);
      else url.searchParams.delete('eco');
      
      if (el.filterToolsOnly && el.filterToolsOnly.checked) url.searchParams.set('tools_only', '1');
      else url.searchParams.delete('tools_only');
      
      if (el.sortSelect && el.sortSelect.value !== 'risk_desc') url.searchParams.set('sort', el.sortSelect.value);
      else url.searchParams.delete('sort');
    }
    
    if (push) {
      history.pushState(null, '', url);
    } else {
      history.replaceState(null, '', url);
    }
  }

  window.addEventListener('popstate', async () => {
    // Re-parse URL params on back/forward navigation
    parseUrlParams();
    if (activeTab === "directory") applyDirectoryFilters();
    else if (activeTab === "advisories") applyAdvisoryFilters();
    
    const params = new URLSearchParams(window.location.search);
    const serverParam = params.get('server');
    const versionParam = params.get('version');
    
    if (serverParam) {
      const serverEntry = catalogIndex.find(s => s.package_name === serverParam || s.display_name === serverParam);
      if (serverEntry && !el.serverModal.open) {
        await openServerModal(serverEntry.package_name, serverEntry.shard_file, false);
        if (versionParam && currentInspectedServer && currentInspectedServer.versions) {
          const targetVer = currentInspectedServer.versions.find(v => v.version === versionParam);
          if (targetVer) selectVersion(targetVer, false);
        }
      }
    } else if (el.serverModal.open) {
      el.serverModal.close();
    }
  });

  async function init() {
    setupEventListeners();
    await Promise.all([loadCatalogIndex(), loadAdvisories()]);
    
    // Handle deep linking from URL query params
    parseUrlParams();
    const params = new URLSearchParams(window.location.search);
    const serverParam = params.get('server');
    const versionParam = params.get('version');
    
    const qParam = params.get('q');
    const statusParam = params.get('status');
    const ecoParam = params.get('eco');
    const patchParam = params.get('patch');

    let filtersUpdated = false;

    if (qParam) {
      directorySearchQuery = qParam.toLowerCase();
      if (el.directorySearchInput) el.directorySearchInput.value = qParam;
      filtersUpdated = true;
    }
    if (statusParam) {
      if (statusParam === 'vulnerable') activeVulnFilter = "VULNERABLE";
      else if (statusParam === 'safe') activeVulnFilter = "SAFE";
      if (el.vulnStatusChips) {
        el.vulnStatusChips.querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
        const btn = el.vulnStatusChips.querySelector(`[data-vuln="${activeVulnFilter}"]`);
        if (btn) btn.classList.add("active");
      }
      filtersUpdated = true;
    }
    if (ecoParam) {
      activeDirectoryEco = ecoParam; // Might need exact casing matching chip data-eco, but chip handler does toLowerCase()
      if (el.directoryEcoChips) {
        el.directoryEcoChips.querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
        const btn = Array.from(el.directoryEcoChips.querySelectorAll(".chip")).find(c => c.dataset.eco.toLowerCase() === ecoParam.toLowerCase());
        if (btn) btn.classList.add("active");
      }
      filtersUpdated = true;
    }
    if (patchParam) {
      activePatchFilter = patchParam;
      filtersUpdated = true;
    }

    if (filtersUpdated) {
      switchTab("directory");
      applyDirectoryFilters();
    }
    
    if (serverParam) {
      // Find the server in the catalog
      const serverEntry = catalogIndex.find(s => s.package_name === serverParam || s.display_name === serverParam);
      if (serverEntry) {
        switchTab("directory", false);
        // Open modal
        await openServerModal(serverEntry.package_name, serverEntry.shard_file, false);
        
        // If version param provided, select it after modal opens
        if (versionParam && currentInspectedServer && currentInspectedServer.versions) {
          const targetVer = currentInspectedServer.versions.find(v => v.version === versionParam);
          if (targetVer) {
            // Update UI pills
            el.modalVersionPills.querySelectorAll(".version-pill").forEach((b) => b.classList.remove("active"));
            const pill = el.modalVersionPills.querySelector(`.version-pill[data-ver="${versionParam}"]`);
            if (pill) pill.classList.add("active");
            
            selectVersion(targetVer, false);
          }
        }
      }
    } else {
       // Just render normally if no server modal to open
       if (activeTab === "directory") applyDirectoryFilters();
       else if (activeTab === "advisories") applyAdvisoryFilters();
    }
  }

  // Event Listeners
  function setupEventListeners() {
    // Modal Toolset Search Handler
    const modalToolSearch = document.getElementById("modalToolSearch");
    if (modalToolSearch) {
      modalToolSearch.addEventListener("input", (e) => {
        const query = e.target.value.toLowerCase().trim();
        const toolCards = document.querySelectorAll("#modal-tools-container .tool-signature-card");
        let visibleCount = 0;
        
        toolCards.forEach(card => {
          const textContent = card.textContent.toLowerCase();
          if (textContent.includes(query)) {
            card.style.display = "";
            visibleCount++;
          } else {
            card.style.display = "none";
          }
        });
        
        const countSpan = document.getElementById("modalToolSearchCount");
        if (countSpan) {
          countSpan.textContent = query ? `Showing ${visibleCount} of ${toolCards.length} tools` : "";
        }
      });
    }

    // Tab Switching
    if (el.compareBaseSelect) {
      el.compareBaseSelect.addEventListener("change", () => {
        if (currentInspectedVersion) {
          selectVersion(currentInspectedVersion);
        }
      });
    }
    el.tabDirectory.addEventListener("click", () => {
      switchTab("directory", true);
      syncToUrl();
    });
    el.tabAdvisories.addEventListener("click", () => {
      switchTab("advisories", true);
      syncToUrl();
    });
    if (el.tabAudit) el.tabAudit.addEventListener("click", () => {
      switchTab("audit", true);
      syncToUrl();
    });

    // Audit Presets
    const PRESETS = {
      claude: {
        "mcpServers": {
          "vulnerable-5ire": {
            "command": "npx",
            "args": ["-y", "5ire@1.0.0"]
          },
          "vulnerable-1panel": {
            "command": "npx",
            "args": ["-y", "1Panel@1.0.0"]
          },
          "vulnerable-ckan": {
            "command": "npx",
            "args": ["-y", "@aborruso/ckan-mcp-server@0.1.0"]
          }
        }
      },
      cursor: {
        "mcpServers": {
          "postgres": {
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-postgres", "postgresql://localhost/mydb"]
          },
          "brave-search": {
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-brave-search"]
          }
        }
      },
      clean: {
        "mcpServers": {
          "sqlite": {
            "command": "uvx",
            "args": ["mcp-server-sqlite", "--db-path", "~/test.db"]
          },
          "github": {
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-github"]
          }
        }
      }
    };

    document.querySelectorAll('.btn-preset').forEach(btn => {
      btn.addEventListener('click', (e) => {
        const presetKey = e.target.dataset.preset;
        if (PRESETS[presetKey]) {
          const configJson = JSON.stringify(PRESETS[presetKey], null, 2);
          handleAuditText(configJson);
        }
      });
    });

    // Audit Zone
    if (el.auditZone) {
      el.auditZone.addEventListener("dragover", (e) => {
        e.preventDefault();
        el.auditZone.classList.add("dragover");
      });
      el.auditZone.addEventListener("dragleave", () => {
        el.auditZone.classList.remove("dragover");
      });
      el.auditZone.addEventListener("drop", (e) => {
        e.preventDefault();
        el.auditZone.classList.remove("dragover");
        if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
          handleAuditFile(e.dataTransfer.files[0]);
        }
      });
      el.auditZone.addEventListener("click", () => {
        el.auditFileInput.click();
      });
      el.auditFileInput.addEventListener("change", (e) => {
        if (e.target.files && e.target.files.length > 0) {
          handleAuditFile(e.target.files[0]);
        }
      });
      document.addEventListener("paste", (e) => {
        if (activeTab === "audit" && e.clipboardData) {
          const text = e.clipboardData.getData("text");
          if (text) handleAuditText(text);
        }
      });
    }

    if (el.auditBtnCopyRemediated) {
      el.auditBtnCopyRemediated.addEventListener("click", () => {
        const code = el.auditExportPreview.querySelector("code").textContent;
        navigator.clipboard.writeText(code).then(() => {
          el.auditExportToast.style.display = "block";
          setTimeout(() => {
            el.auditExportToast.style.display = "none";
          }, 2000);
        });
      });
    }

    if (el.auditBtnDownloadConfig) {
      el.auditBtnDownloadConfig.addEventListener("click", () => {
        if (!lastRemediatedConfig) return;
        const blob = new Blob([JSON.stringify(lastRemediatedConfig, null, 2)], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "mcp_config_fixed.json";
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
      });
    }

    if (el.auditBtnExportReportMd) {
      el.auditBtnExportReportMd.addEventListener("click", () => {
        if (!lastAuditResults || lastAuditResults.length === 0) return;
        
        const timestamp = new Date().toISOString();
        let md = `# MCP Security Audit Report\n\n`;
        md += `Generated: ${timestamp}\n\n`;
        md += `## Summary\n\n`;
        md += `- **Total Servers Analyzed:** ${lastAuditStats.total}\n`;
        md += `- **Clean / Safe Servers:** ${lastAuditStats.safe}\n`;
        md += `- **Vulnerable Servers:** ${lastAuditStats.vuln}\n`;
        md += `- **Total Advisories Detected:** ${lastAuditStats.advisories}\n\n`;
        
        md += `## Vulnerable Servers\n\n`;
        
        const vulnServers = lastAuditResults.filter(r => r.isVulnerable);
        if (vulnServers.length === 0) {
            md += `No vulnerabilities found.\n\n`;
        } else {
            vulnServers.forEach(res => {
                md += `### ${res.name}\n\n`;
                md += `- **Package:** \`${res.parsedPackage}\`\n`;
                md += `- **Installed Version:** \`${res.version || 'Unknown'}\`\n`;
                md += `- **Recommended Safe Version:** \`${res.safeVersion ? 'v' + res.safeVersion : 'Unknown'}\`\n\n`;
                md += `**Advisories:**\n`;
                if (res.advisories && res.advisories.length > 0) {
                    res.advisories.forEach(adv => {
                        md += `- [${adv.displayId}](https://osv.dev/vulnerability/${adv.id}) (${adv.severity} - CVSS ${adv.cvssScore || 'N/A'}): ${adv.summary}\n`;
                    });
                } else {
                    md += `- None\n`;
                }
                md += `\n`;
            });
        }
        
        md += `## Remediated Configuration Snippet\n\n`;
        if (lastRemediatedConfig) {
            md += `\`\`\`json\n${JSON.stringify(lastRemediatedConfig, null, 2)}\n\`\`\`\n\n`;
        } else {
            md += `No remediation generated.\n\n`;
        }
        
        const blob = new Blob([md], { type: "text/markdown;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "mcp_security_audit_report.md";
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
      });
    }

    // Directory Search & Filters
    el.directorySearchInput.addEventListener("input", (e) => {
      directorySearchQuery = e.target.value.trim().toLowerCase();
      applyDirectoryFilters();
    });

    el.vulnStatusChips.addEventListener("click", (e) => {
      const btn = e.target.closest("button");
      if (!btn) return;
      el.vulnStatusChips.querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
      btn.classList.add("active");
      activeVulnFilter = btn.dataset.vuln;
      applyDirectoryFilters();
    });

    if (document.getElementById("protocol-trust-chips")) {
      document.getElementById("protocol-trust-chips").addEventListener("click", (e) => {
        const btn = e.target.closest("button");
        if (!btn) return;
        document.getElementById("protocol-trust-chips").querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
        btn.classList.add("active");
        activeProtocolTrust = btn.dataset.protocol;
        applyDirectoryFilters();
      });
    }

    if (document.getElementById("supply-chain-chips")) {
      document.getElementById("supply-chain-chips").addEventListener("click", (e) => {
        const btn = e.target.closest("button");
        if (!btn) return;
        document.getElementById("supply-chain-chips").querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
        btn.classList.add("active");
        activeSupplyChain = btn.dataset.supply;
        applyDirectoryFilters();
      });
    }

    el.riskTierChips.addEventListener("click", (e) => {
      const btn = e.target.closest("button");
      if (!btn) return;
      el.riskTierChips.querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
      btn.classList.add("active");
      activeRiskFilter = btn.dataset.risk;
      applyDirectoryFilters();
    });

    el.directoryEcoChips.addEventListener("click", (e) => {
      const btn = e.target.closest("button");
      if (!btn) return;
      el.directoryEcoChips.querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
      btn.classList.add("active");
      activeDirectoryEco = btn.dataset.eco;
      applyDirectoryFilters();
    });

    // Advisory Search & Filters
    el.filterToolsOnly.addEventListener("change", (e) => {
      applyDirectoryFilters();
      if (allAdvisories.length > 0) applyAdvisoryFilters();
    });
    
    if (el.sortSelect) {
      el.sortSelect.addEventListener("change", applyDirectoryFilters);
    }

    el.advisorySearchInput.addEventListener("input", (e) => {
      advisorySearchQuery = e.target.value.trim().toLowerCase();
      applyAdvisoryFilters();
    });

    el.advisorySeverityChips.addEventListener("click", (e) => {
      const btn = e.target.closest("button");
      if (!btn) return;
      el.advisorySeverityChips.querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
      btn.classList.add("active");
      activeAdvisorySeverity = btn.dataset.severity;
      applyAdvisoryFilters();
    });

    el.advisoryEcoChips.addEventListener("click", (e) => {
      const btn = e.target.closest("button");
      if (!btn) return;
      el.advisoryEcoChips.querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
      btn.classList.add("active");
      activeAdvisoryEco = btn.dataset.ecosystem;
      applyAdvisoryFilters();
    });

    // Modal Close buttons
    el.serverModalClose.addEventListener("click", () => {
      el.serverModal.close();
      const url = new URL(window.location);
      url.searchParams.delete('server');
      url.searchParams.delete('version');
      history.pushState(null, '', url);
    });
    el.serverModal.addEventListener("click", (e) => {
      if (e.target === el.serverModal) {
        el.serverModal.close();
        const url = new URL(window.location);
        url.searchParams.delete('server');
        url.searchParams.delete('version');
        history.pushState(null, '', url);
      }
    });

    el.advisoryModalClose.addEventListener("click", () => el.advisoryModal.close());
    el.advisoryModal.addEventListener("click", (e) => {
      if (e.target === el.advisoryModal) el.advisoryModal.close();
    });

    // Modal Canonical Hash Copy Delegation
    if (el.modalCanonicalHash) {
      el.modalCanonicalHash.addEventListener("click", (e) => {
        const copyTarget = e.target.closest("[data-copy-hash]");
        if (!copyTarget) return;
        const hash = copyTarget.dataset.copyHash || "";
        if (!hash) return;
        copyTextToClipboard(hash, () => {}, () => {});
      });
    }

    // Modal Vulnerable Tool Tag Delegation
    if (el.selectedVersionVulnContainer) {
      el.selectedVersionVulnContainer.addEventListener("click", (e) => {
        const toolTag = e.target.closest(".tool-tag-danger[data-pkg][data-tool]");
        if (!toolTag) return;
        window.openInspectorModal(toolTag.dataset.pkg, toolTag.dataset.tool);
      });
    }

    // Exporter Buttons
    document.querySelectorAll(".btn-export").forEach((btn) => {
      btn.addEventListener("click", () => exportConfig(btn.dataset.client));
    });

    // Directory Card Tool Drawer, Basket, Tool Pill & Fingerprint Copy Delegation
    el.serversContainer.addEventListener("click", (e) => {
      const basketBtn = e.target.closest(".btn-add-basket[data-pkg]");
      if (basketBtn && !basketBtn.disabled) {
        window.toggleBasket(basketBtn.dataset.pkg);
        return;
      }

      const toolPill = e.target.closest(".tool-pill[data-pkg][data-tool]");
      if (toolPill) {
        window.openInspectorModal(toolPill.dataset.pkg, toolPill.dataset.tool);
        return;
      }

      const fpBadge = e.target.closest(".fp-badge[data-copy-hash]");
      if (fpBadge) {
        const hash = fpBadge.dataset.copyHash || "";
        const tooltip = fpBadge.querySelector(".tooltip");
        const showTooltip = (msg) => {
          if (!tooltip) return;
          tooltip.textContent = msg;
          tooltip.style.display = "inline";
          setTimeout(() => {
            tooltip.textContent = "Copy";
            tooltip.style.display = "none";
          }, 2000);
        };
        copyTextToClipboard(hash, () => showTooltip("Copied!"), () => showTooltip("Copy failed"));
        return;
      }

      if (e.target.classList.contains("btn-tool-drawer-toggle")) {
        const pkg = e.target.dataset.pkg;
        const total = e.target.dataset.total;
        const drawer = e.target.nextElementSibling;
        if (!drawer || !drawer.classList.contains("inline-tool-drawer")) return;

        const isExpanded = expandedToolServers.has(pkg);
        if (isExpanded) {
          expandedToolServers.delete(pkg);
          drawer.style.display = "none";
          e.target.textContent = `Explore Tools ▾ (${total})`;
        } else {
          expandedToolServers.add(pkg);
          drawer.style.display = "block";
          e.target.textContent = `Hide Tools ▴`;
          const input = drawer.querySelector(".tool-microsearch-input");
          if (input) input.focus();
        }
      }
    });

    el.serversContainer.addEventListener("input", (e) => {
      if (e.target.classList.contains("tool-microsearch-input")) {
        const query = e.target.value.toLowerCase();
        const drawer = e.target.closest(".inline-tool-drawer");
        if (!drawer) return;
        
        const pills = drawer.querySelectorAll(".drawer-tool-pills .tool-pill");
        let matchCount = 0;
        
        pills.forEach(pill => {
          // extract only the text, strip "🔧 " emoji
          const toolName = pill.textContent.replace("🔧 ", "").toLowerCase();
          if (toolName.includes(query)) {
            pill.style.display = "inline-flex";
            matchCount++;
          } else {
            pill.style.display = "none";
          }
        });
        
        const badge = drawer.querySelector(".tool-match-badge");
        if (badge) {
          badge.textContent = `[ ${matchCount} / ${pills.length} ]`;
        }
        
        let noMatchMsg = drawer.querySelector(".no-tool-matches");
        if (matchCount === 0) {
          if (!noMatchMsg) {
            noMatchMsg = document.createElement("div");
            noMatchMsg.className = "no-tool-matches";
            drawer.querySelector(".drawer-tool-pills").appendChild(noMatchMsg);
          }
          noMatchMsg.textContent = `No tools match "${e.target.value}"`;
          noMatchMsg.style.display = "block";
        } else {
          if (noMatchMsg) {
            noMatchMsg.style.display = "none";
          }
        }
      }
    });
  }

  function switchTab(tab, push = true) {
    activeTab = tab;
    
    // Reset all
    [el.tabDirectory, el.tabAdvisories, el.tabAudit].forEach(t => {
      if(t) {
        t.classList.remove("active");
        t.setAttribute("aria-selected", "false");
      }
    });
    [el.viewDirectory, el.viewAdvisories, el.viewAudit].forEach(v => {
      if(v) v.style.display = "none";
    });

    if (tab === "directory") {
      el.tabDirectory.classList.add("active");
      el.tabDirectory.setAttribute("aria-selected", "true");
      el.viewDirectory.style.display = "block";
    } else if (tab === "advisories") {
      el.tabAdvisories.classList.add("active");
      el.tabAdvisories.setAttribute("aria-selected", "true");
      el.viewAdvisories.style.display = "block";
    } else if (tab === "audit") {
      if (el.tabAudit) {
        el.tabAudit.classList.add("active");
        el.tabAudit.setAttribute("aria-selected", "true");
      }
      if (el.viewAudit) el.viewAudit.style.display = "block";
      checkBridgeConnection();
    }
  }

  // Config Auditing Logic
  function handleAuditFile(file) {
    const reader = new FileReader();
    reader.onload = (e) => {
      handleAuditText(e.target.result);
    };
    reader.readAsText(file);
  }

  function stripComments(text) {
    // Strip /* */ comments
    let clean = text.replace(/\/\*[\s\S]*?\*\//g, '');
    
    // Process character by character for safer JSONC stripping
    let out = '';
    let inString = false;
    let i = 0;
    while(i < clean.length) {
      if(clean[i] === '"' && (i === 0 || clean[i-1] !== '\\')) {
        inString = !inString;
        out += clean[i];
        i++;
        continue;
      }
      if(!inString && clean[i] === '/' && clean[i+1] === '/') {
        while(i < clean.length && clean[i] !== '\n') i++;
        out += '\n';
        continue;
      }
      out += clean[i];
      i++;
    }
    // Remove trailing commas
    out = out.replace(/,\s*([\]}])/g, '$1');
    return out;
  }

  async function handleAuditText(text) {
    if (!allAdvisories || allAdvisories.length === 0) {
      await loadAdvisories();
    }
    
    let configObj = null;
    try {
      const cleanText = stripComments(text);
      configObj = JSON.parse(cleanText);
    } catch (e) {
      alert("Invalid JSON configuration pasted or dropped.");
      return;
    }

    if (!configObj) return;

    let serversObj = configObj.mcpServers || configObj.mcp_servers || configObj.context_servers || configObj.servers;
    
    // Check if root itself is a dictionary of server configs
    if (!serversObj && typeof configObj === 'object' && !Array.isArray(configObj)) {
        let isRoot = true;
        for (let k in configObj) {
            if (typeof configObj[k] !== 'object' || (!configObj[k].command && !configObj[k].args)) {
                isRoot = false;
                break;
            }
        }
        if (isRoot) serversObj = configObj;
    }

    if (!serversObj) {
      alert("No MCP servers found in the provided configuration.");
      return;
    }

    const auditResults = [];
    const remediatedServersObj = JSON.parse(JSON.stringify(serversObj));
    let remediated = false;

    for (const [name, conf] of Object.entries(serversObj)) {
      if (typeof conf !== "object") continue;
      
      let command = conf.command;
      let args = conf.args || [];
      if (typeof command === "object") {
         args = command.args || args;
         command = command.path || command.command;
      }

      if (!command) continue;

      const parsed = extractPackageInfo(command, args);
      
      let matchedServer = null;
      let isVuln = false;
      let safeVersion = null;
      let advisories = [];

      if (parsed && parsed.packageName) {
         matchedServer = catalogIndex.find(s => s.package_name === parsed.packageName || s.display_name === parsed.packageName);
      }

      if (matchedServer) {
         if (matchedServer.is_vulnerable) {
            isVuln = true;
            safeVersion = matchedServer.recommended_safe_version;
            
            if (parsed?.version && safeVersion && parsed.version === safeVersion) {
               isVuln = false;
            }

            if (isVuln) {
                advisories = findMatchingAdvisoriesForPackage(matchedServer?.package_name || parsed?.packageName, parsed?.version, safeVersion);
            }
            
            // Generate remediation diff if safe version exists
            if (safeVersion && isVuln) {
               remediated = true;
               remediatedServersObj[name] = generateRemediatedConfig(conf, parsed, safeVersion);
            }
         }
      }

      auditResults.push({
         name: name,
         command: [command, ...args].join(" "),
         parsedPackage: parsed ? parsed.packageName : "Unknown",
         parsedVersion: parsed ? parsed.version : "Unknown",
         isVulnerable: isVuln,
         matchedServer: matchedServer,
         safeVersion: safeVersion,
         advisories: advisories
      });
    }

    renderAuditResults(auditResults, configObj, remediatedServersObj, remediated);
  }

  function normalizePkgName(name) {
    return String(name || "").trim().toLowerCase().replace(/_/g, "-");
  }

  function findMatchingAdvisoriesForPackage(pkgName, pinnedVersion, safeVersion) {
    if (!pkgName || !Array.isArray(allAdvisories)) return [];
    const target = normalizePkgName(pkgName);
    const matched = [];

    for (const adv of allAdvisories) {
      const affectedList = Array.isArray(adv.affected) ? adv.affected : [];
      let pkgMatch = false;
      let dbSpec = adv.database_specific || {};

      for (const aff of affectedList) {
        const affName = normalizePkgName(aff.package?.name);
        if (affName && (affName === target || affName.endsWith("/" + target) || target.endsWith("/" + affName))) {
          pkgMatch = true;
          if (aff.database_specific) dbSpec = { ...dbSpec, ...aff.database_specific };
          break;
        }
      }
      if (!pkgMatch) continue;

      const cveAlias = Array.isArray(adv.aliases) ? adv.aliases.find((a) => String(a).startsWith("CVE-")) : null;
      const displayId = cveAlias && !String(adv.id).startsWith("CVE-") ? `${adv.id} (${cveAlias})` : (adv.id || "UNKNOWN-ADVISORY");
      const severity = String(dbSpec.severity || getSeverity(adv) || "HIGH").toUpperCase();
      const cvss = dbSpec.cvss_score !== undefined && dbSpec.cvss_score !== null ? Number(dbSpec.cvss_score) : null;

      matched.push({
        id: adv.id || "UNKNOWN",
        displayId,
        severity,
        cvssScore: !Number.isNaN(cvss) && cvss !== null ? cvss.toFixed(1) : null,
        summary: adv.summary || "Known MCP vulnerability affecting this package."
      });
    }
    return matched;
  }

  function extractPackageInfo(command, args) {
      let eco = "generic";
      let pkgName = null;
      let version = null;
      let p_args = Array.isArray(args) ? args.map(a => String(a)) : [];

      if (command.includes("npx") || command.includes("npm")) {
          eco = "npm";
          for (let arg of p_args) {
              if (arg.startsWith("-")) continue;
              if (arg === "npm" || arg === "npx" || arg === "run" || arg === "exec") continue;
              
              let parts = arg.split("@");
              if (arg.startsWith("@")) {
                 if (parts.length > 2) {
                     pkgName = "@" + parts[1];
                     version = parts[2];
                 } else {
                     pkgName = arg;
                 }
              } else {
                 pkgName = parts[0];
                 if (parts.length > 1) version = parts[1];
              }
              break;
          }
      } else if (command.includes("uvx") || command.includes("pipx") || command.includes("python")) {
          eco = "PyPI";
          let idx = 0;
          if (command.includes("python")) {
             while (idx < p_args.length && (p_args[idx] === "-m" || p_args[idx] === "pip" || p_args[idx].startsWith("-"))) {
                 idx++;
             }
          }
          if (idx < p_args.length) {
              let arg = p_args[idx];
              // Handle uvx syntax like pkg==1.0.0
              if (arg.includes("==")) {
                  let parts = arg.split("==");
                  pkgName = parts[0];
                  version = parts[1];
              } else if (arg.includes("@")) {
                  let parts = arg.split("@");
                  pkgName = parts[0];
                  version = parts[1];
              } else {
                  pkgName = arg;
              }
          }
      }

      if (!pkgName) return null;
      return { ecosystem: eco, packageName: pkgName, version: version };
  }

  function generateRemediatedConfig(originalConf, parsed, safeVersion) {
      const newConf = JSON.parse(JSON.stringify(originalConf));
      let args = Array.isArray(newConf.args) ? newConf.args : [];
      let command = newConf.command;
      
      let p_args = args.slice();
      let modified = false;

      if (parsed.ecosystem === "npm") {
          for (let i = 0; i < p_args.length; i++) {
              let arg = p_args[i];
              if (arg.startsWith("-")) continue;
              if (arg === "npm" || arg === "npx" || arg === "run" || arg === "exec") continue;
              
              p_args[i] = `${parsed.packageName}@${safeVersion}`;
              modified = true;
              break;
          }
      } else if (parsed.ecosystem === "PyPI") {
          let idx = 0;
          if (command.includes("python")) {
             while (idx < p_args.length && (p_args[idx] === "-m" || p_args[idx] === "pip" || p_args[idx].startsWith("-"))) {
                 idx++;
             }
          }
          if (idx < p_args.length) {
              let arg = p_args[idx];
              if (arg.includes("==")) {
                  p_args[idx] = `${parsed.packageName}==${safeVersion}`;
                  modified = true;
              } else if (arg.includes("@")) {
                  p_args[idx] = `${parsed.packageName}@${safeVersion}`;
                  modified = true;
              } else {
                  // Not pinned before, pin it now
                  if (command.includes("uvx") || command.includes("pipx")) {
                      p_args[idx] = `${parsed.packageName}@${safeVersion}`;
                  } else {
                      p_args[idx] = `${parsed.packageName}==${safeVersion}`;
                  }
                  modified = true;
              }
          }
      }

      if (modified) {
          newConf.args = p_args;
      }
      return newConf;
  }

  function renderAuditResults(results, originalConfig, remediatedServersObj, remediated) {
      el.auditZone.style.display = "none";
      el.auditResultsContainer.style.display = "block";

      let safeCount = 0;
      let vulnCount = 0;
      let advisoriesCount = 0;

      let listHtml = "";

      results.forEach(res => {
          if (res.isVulnerable) vulnCount++;
          else if (res.matchedServer) safeCount++;
          
          if (res.advisories) advisoriesCount += res.advisories.length;

          let statusClass = res.isVulnerable ? "vulnerable" : (res.matchedServer ? "clean" : "unknown");
          let statusBadge = "";
          let vulnInfo = "";

          if (res.isVulnerable) {
              statusBadge = `<span class="badge badge-danger">🔴 Vulnerable</span>`;
              
              let advListHtml = "";
              if (res.advisories && res.advisories.length > 0) {
                  advListHtml = `<div class="audit-cve-list">`;
                  res.advisories.forEach(adv => {
                      const sev = adv.severity || "UNKNOWN";
                      const sevClass = `risk-${sev.toLowerCase()}`;
                      const cvssText = adv.cvssScore ? `${sev} • CVSS ${adv.cvssScore}` : sev;
                      advListHtml += `
                          <div class="audit-cve-item">
                              <div class="cve-item-header">
                                  <span class="badge ${sevClass}">${escapeHtml(cvssText)}</span>
                                  <a href="https://osv.dev/vulnerability/${escapeHtml(adv.id)}" target="_blank" class="cve-id-link">${escapeHtml(adv.displayId)}</a>
                              </div>
                              ${(() => {
                                 const urls = resolveAdvisorySourceUrls(adv.id, adv.aliases);
                                 let badges = "";
                                 if (urls.cve) badges += `<a href="${escapeHtml(urls.cve)}" target="_blank" rel="noopener noreferrer" class="badge badge-primary">CVE.org</a> `;
                                 if (urls.nvd) badges += `<a href="${escapeHtml(urls.nvd)}" target="_blank" rel="noopener noreferrer" class="badge badge-primary">NVD</a> `;
                                 if (urls.ghsa) badges += `<a href="${escapeHtml(urls.ghsa)}" target="_blank" rel="noopener noreferrer" class="badge badge-primary">GHSA</a> `;
                                 badges += `<a href="${escapeHtml(urls.osv)}" target="_blank" rel="noopener noreferrer" class="badge badge-secondary">OSV.dev</a>`;
                                 return `<div class="provenance-badges" style="margin-bottom: 5px;">${badges}</div>`;
                              })()}
                              <div class="cve-item-summary">${escapeHtml(adv.summary)}</div>
                          </div>
                      `;
                  });
                  advListHtml += `</div>`;
              }
              
              vulnInfo = `
                  <div class="audit-server-vuln-info">
                      <p><strong>⚠️ Security Risk Detected</strong></p>
                      <p>Found <strong>${escapeHtml(res.parsedPackage)}</strong> which has known vulnerabilities.</p>
                      ${advListHtml}
                      ${res.safeVersion ? `<p>Recommended Fix: Pin to <strong>v${escapeHtml(res.safeVersion)}</strong></p>` : `<p>No safe version known yet.</p>`}
                  </div>
              `;
          } else if (res.matchedServer) {
              statusBadge = `<span class="badge badge-success">🟢 Clean</span>`;
          } else {
              statusBadge = `<span class="badge">⚪ Unknown Package</span>`;
          }

          listHtml += `
              <div class="audit-server-item ${statusClass}">
                  <div class="audit-server-header">
                      <div>
                          <div class="audit-server-title">${escapeHtml(res.name)}</div>
                          <div class="audit-server-cmd">${escapeHtml(res.command)}</div>
                      </div>
                      ${statusBadge}
                  </div>
                  ${vulnInfo}
              </div>
          `;
      });

      el.auditTotalServers.textContent = results.length;
      el.auditSafeServers.textContent = safeCount;
      el.auditVulnServers.textContent = vulnCount;
      
      const elAdvisoriesStat = document.getElementById("audit-advisories-stat");
      const elAdvisoriesCount = document.getElementById("audit-advisories-count");
      if (elAdvisoriesStat && elAdvisoriesCount) {
          if (advisoriesCount > 0) {
              elAdvisoriesStat.style.display = "block";
              elAdvisoriesCount.textContent = advisoriesCount;
          } else {
              elAdvisoriesStat.style.display = "none";
          }
      }
      
      el.auditServerList.innerHTML = listHtml;

      lastAuditResults = results;
      lastAuditStats = { total: results.length, safe: safeCount, vuln: vulnCount, advisories: advisoriesCount };

      if (remediated) {
          el.auditRemediationPanel.style.display = "block";
          
          let newConfigObj = JSON.parse(JSON.stringify(originalConfig));
          if (newConfigObj.mcpServers) newConfigObj.mcpServers = remediatedServersObj;
          else if (newConfigObj.mcp_servers) newConfigObj.mcp_servers = remediatedServersObj;
          else if (newConfigObj.context_servers) newConfigObj.context_servers = remediatedServersObj;
          else if (newConfigObj.servers) newConfigObj.servers = remediatedServersObj;
          else newConfigObj = remediatedServersObj;

          lastRemediatedConfig = newConfigObj;
          el.auditExportPreview.querySelector("code").textContent = JSON.stringify(newConfigObj, null, 2);
      } else {
          lastRemediatedConfig = null;
          el.auditRemediationPanel.style.display = "none";
      }
  }

  // Load Data
  async function loadCatalogIndex() {
    try {
      const res = await fetch("data/mcp_catalog_index.json");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      catalogIndex = await res.json();
      updateTopMetrics();
      applyDirectoryFilters();
    } catch (err) {
      console.error("Failed to load mcp_catalog_index.json:", err);
      el.serversContainer.innerHTML = `<div class="error-msg">Failed to load server catalog index. Ensure <code>python -m mcp_vulnerabilities.site_builder</code> has run.</div>`;
    }
  }

  async function loadAdvisories() {
    try {
      const res = await fetch("data/vulnerabilities.json");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      allAdvisories = await res.json();
      updateTopMetrics();
      applyAdvisoryFilters();
    } catch (err) {
      console.error("Failed to load vulnerabilities.json:", err);
    }
  }

  function updateTopMetrics() {
    if (catalogIndex.length > 0) {
      const total = catalogIndex.length;
      const vuln = catalogIndex.filter((s) => s.is_vulnerable).length;
      const safe = total - vuln;
      el.statTotalServers.textContent = total.toLocaleString();
      el.statVulnServers.textContent = vuln.toLocaleString();
      el.statSafeServers.textContent = safe.toLocaleString();
      
      const dirTotalCount = document.getElementById("directory-total-count");
      if (dirTotalCount) {
        dirTotalCount.textContent = total.toLocaleString();
      }
    }
    if (allAdvisories.length > 0) {
      el.statTotalAdvisories.textContent = allAdvisories.length.toLocaleString();
    }
  }

  // Directory Filters & Render
  function applyDirectoryFilters() {
    filteredServers = catalogIndex.filter((server) => {
      // Vulnerability filter
      if (activeVulnFilter === "VULNERABLE" && !server.is_vulnerable) return false;
      if (activeVulnFilter === "SAFE" && server.is_vulnerable) return false;

      // Risk Tier filter
      if (activeRiskFilter !== "ALL") {
        if (getServerCompositeRisk(server).toUpperCase() !== activeRiskFilter) return false;
      }

      // Protocol Trust Filter
      if (activeProtocolTrust !== "ALL") {
        const tier = (server.protocol_trust_tier || "LOW").toUpperCase();
        if (activeProtocolTrust === "HIGH" && tier !== "HIGH" && tier !== "CRITICAL") return false;
        if (activeProtocolTrust === "LOW" && tier !== "LOW") return false;
        if (activeProtocolTrust === "MEDIUM" && tier !== "MEDIUM") return false;
      }

      // Supply Chain Filter
      if (activeSupplyChain !== "ALL") {
        const status = server.dual_axis_status || "UNKNOWN";
        const cves = server.supply_chain_cve_count || 0;
        
        if (activeSupplyChain === "OFFLINE" && status !== "OFFLINE_OR_UNREACHABLE") return false;
        if (activeSupplyChain === "CLEAN" && (status !== "SCANNED" || cves > 0)) return false;
        if (activeSupplyChain === "VULNERABLE" && (status !== "SCANNED" || cves === 0)) return false;
      }

      // Ecosystem filter
      if (activeDirectoryEco !== "ALL") {
        if ((server.ecosystem || "").toLowerCase() !== activeDirectoryEco.toLowerCase()) return false;
      }

      // Has Tools Only Filter
      if (el.filterToolsOnly && el.filterToolsOnly.checked) {
        if (!server.tools_count || server.tools_count === 0) return false;
      }

      // Patch filter logic
      if (activePatchFilter === "available") {
        if (!server.is_vulnerable || !server.recommended_safe_version) return false;
      } else if (activePatchFilter === "unpatched") {
        if (!server.is_vulnerable || server.recommended_safe_version) return false;
      }

      // Search Query
      if (directorySearchQuery) {
        const query = directorySearchQuery;
        const inName = (server.package_name || "").toLowerCase().includes(query);
        const inDisplay = (server.display_name || "").toLowerCase().includes(query);
        const inDesc = (server.description || "").toLowerCase().includes(query);
        const inAuthor = (server.author || "").toLowerCase().includes(query);
        const inTools = (server.tools_sample || []).some((t) => t.toLowerCase().includes(query));
        if (!inName && !inDisplay && !inDesc && !inAuthor && !inTools) return false;
      }

      return true;
    });

    const sortCriteria = el.sortSelect ? el.sortSelect.value : "risk_desc";
    filteredServers = applySorting(filteredServers, sortCriteria);

    el.directoryResultsCount.textContent = `Showing ${filteredServers.length.toLocaleString()} of ${catalogIndex.length.toLocaleString()} servers`;
    renderDirectoryCards();
    if (typeof syncToUrl === "function") syncToUrl();
  }

  function applySorting(servers, criteria) {
    const riskWeights = { "CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "MODERATE": 2, "LOW": 1 };
    
    return [...servers].sort((a, b) => {
      if (criteria === "risk_desc") {
        const riskA = riskWeights[getServerCompositeRisk(a).toUpperCase()] || 0;
        const riskB = riskWeights[getServerCompositeRisk(b).toUpperCase()] || 0;
        if (riskA !== riskB) return riskB - riskA;
        return (a.package_name || "").localeCompare(b.package_name || "");
      }
      if (criteria === "advisories_desc") {
        const advA = a.vulnerable_versions_count || 0;
        const advB = b.vulnerable_versions_count || 0;
        if (advA !== advB) return advB - advA;
        return (a.package_name || "").localeCompare(b.package_name || "");
      }
      if (criteria === "tools_desc") {
        const toolsA = a.tools_count || 0;
        const toolsB = b.tools_count || 0;
        if (toolsA !== toolsB) return toolsB - toolsA;
        return (a.package_name || "").localeCompare(b.package_name || "");
      }
      if (criteria === "name_asc") {
        return (a.package_name || "").localeCompare(b.package_name || "");
      }
      if (criteria === "name_desc") {
        return (b.package_name || "").localeCompare(a.package_name || "");
      }
      return 0; // fallback
    });
  }

  function getServerCompositeRisk(server) {
    if (server.composite_risk_tier) {
      const tier = server.composite_risk_tier.toUpperCase();
      return tier === "MODERATE" ? "MEDIUM" : tier;
    }
    if (!server.is_vulnerable) return (server.static_risk_tier || "LOW").toUpperCase();
    let highest = "LOW";
    const severities = { "CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "MODERATE": 2, "LOW": 1, "UNKNOWN": 0 };
    let currentScore = severities[(server.static_risk_tier || "LOW").toUpperCase()] || 0;

    if (server.highest_cve_severity) {
      const cveSev = server.highest_cve_severity.toUpperCase();
      const cveScore = severities[cveSev] || 0;
      if (cveScore > currentScore) {
        currentScore = cveScore;
        highest = cveSev === "MODERATE" ? "MEDIUM" : cveSev;
      }
    }

    (server.versions || []).forEach(v => {
      if (v.is_vulnerable && v.advisories) {
        v.advisories.forEach(adv => {
          let sev = "UNKNOWN";
          if (adv.database_specific?.severity) {
             sev = adv.database_specific.severity.toUpperCase();
          } else if (adv.affected?.[0]?.database_specific?.severity) {
             sev = adv.affected[0].database_specific.severity.toUpperCase();
          } else if (adv.severity) {
             sev = adv.severity.toUpperCase();
          }
          const score = severities[sev] || 0;
          if (score > currentScore) {
            currentScore = score;
            highest = sev === "MODERATE" ? "MEDIUM" : sev;
          }
        });
      }
    });
    
    return currentScore > severities[(server.static_risk_tier || "LOW").toUpperCase()] ? highest : (server.static_risk_tier || "LOW");
  }


  function renderDirectoryCards(append = false) {
    if (filteredServers.length === 0) {
      el.serversContainer.innerHTML = `<div class="empty-state">No MCP servers match the current filters.</div>`;
      return;
    }

    if (!append) {
      visibleCardsCount = BATCH_SIZE;
      el.serversContainer.innerHTML = "";
    } else {
      visibleCardsCount += BATCH_SIZE;
    }

    const toRender = filteredServers.slice(append ? visibleCardsCount - BATCH_SIZE : 0, visibleCardsCount);
    
    if (!append && toRender.length === 0) return;

    const html = toRender.map((s) => {

      const compRisk = getServerCompositeRisk(s);
      const riskClass = `risk-${compRisk.toLowerCase()}`;
      const kevBadge = s.has_active_kev_exploit
        ? `<span class="badge badge-cisa-kev" title="CISA Known Exploited Vulnerability">🚨 CISA KEV Exploit</span>`
        : "";
      const vulnStatusBadge = s.is_vulnerable
        ? `${kevBadge}<span class="badge badge-danger">🔴 ${s.vulnerable_versions_count || 1} Vulnerable Release${s.vulnerable_versions_count > 1 ? "s" : ""}</span>`
        : `<span class="badge badge-success">🟢 Clean Release</span>`;
        
      let dualAxisBadges = "";
      if (s.dual_axis_status) {
        const pTier = s.protocol_trust_tier || "LOW";
        const pEmoji = pTier === "HIGH" || pTier === "CRITICAL" ? "🚨" : pTier === "MEDIUM" ? "⚠️" : "🛡️";
        dualAxisBadges += `<span class="badge badge-protocol-${pTier.toLowerCase()}">${pEmoji} ${pTier} Protocol Risk</span>`;
        
        let supplyText = "Clean Dependencies";
        let supplyStatus = "clean";
        let supplyEmoji = "🟢";
        if (s.dual_axis_status === "OFFLINE_OR_UNREACHABLE") {
          supplyText = "Offline / Unreachable";
          supplyStatus = "offline";
          supplyEmoji = "⚪";
        } else if (s.supply_chain_cve_count > 0) {
          supplyText = `${s.supply_chain_cve_count} Vulnerable Dependencies`;
          supplyStatus = "vulnerable";
          supplyEmoji = "🔴";
        }
        dualAxisBadges += ` <span class="badge badge-supply-${supplyStatus}">${supplyEmoji} ${supplyText}</span>`;
      }

      const safeVerBadge = s.recommended_safe_version
        ? `<span class="safe-rec-pill">Recommended: v${escapeHtml(s.recommended_safe_version)}</span>`
        : "";

      let toolsHtml = "";
      const inBasket = selectedServers.has(s.package_name);
      const isMalicious = s.is_malicious === true || s.composite_risk_tier === 'MALICIOUS';
      const basketBtnClass = isMalicious ? 'btn btn-quarantined' : (inBasket ? 'btn-add-basket active' : 'btn-add-basket');
      const basketBtnText = isMalicious ? '☠️ Malicious (Quarantined)' : (inBasket ? '✓ In Basket' : '+ Add to Basket');
      const basketBtnAttr = isMalicious ? 'disabled' : `data-pkg="${escapeHtml(s.package_name)}"`;


      if (!s.tools_count || s.tools_count === 0) {
        toolsHtml = `
          <div class="tools-section">
            <div class="no-tools-badge">No static tools declared (Remote Endpoint / Gateway)</div>
          </div>
        `;
      } else {
        const isExpanded = expandedToolServers.has(s.package_name);
        const allTools = s.tools_sample || [];
        const displayCount = Math.min(5, allTools.length);
        
        let initialPillsHtml = allTools.slice(0, displayCount)
          .map((t) => `<span class="tool-pill" title="Tool: ${escapeHtml(t)}" data-pkg="${escapeHtml(s.package_name)}" data-tool="${escapeHtml(t)}">🔧 ${escapeHtml(t)}</span>`)
          .join("");
          
        let toggleBtnHtml = "";
        let drawerHtml = "";
        
        if (s.tools_count > 0) {
            const btnText = isExpanded ? "Hide Tools ▴" : `Explore Tools ▾ (${allTools.length})`;
            toggleBtnHtml = `<span class="btn-tool-drawer-toggle" role="button" tabindex="0" onkeypress="if(event.key === 'Enter' || event.key === ' ') { event.preventDefault(); this.click(); }" data-pkg="${escapeHtml(s.package_name)}" data-total="${allTools.length}">${btnText}</span>`;
            
            const displayStyle = isExpanded ? "block" : "none";
            const allPillsHtml = allTools.map((t) => `<span class="tool-pill" title="Tool: ${escapeHtml(t)}" data-pkg="${escapeHtml(s.package_name)}" data-tool="${escapeHtml(t)}">🔧 ${escapeHtml(t)}</span>`).join("");

            const safeTitle = escapeHtml(s.display_name || s.package_name);

            drawerHtml = `
              <div class="inline-tool-drawer" style="display: ${displayStyle};">
                <div class="microsearch-wrap">
                  <input type="text" class="tool-microsearch-input" data-pkg="${escapeHtml(s.package_name)}" placeholder="Filter tools in ${safeTitle}...">
                  <span class="tool-match-badge" id="matchBadge_${escapeHtml(s.package_name)}">[ ${allTools.length} / ${allTools.length} ]</span>
                </div>
                <div id="toolPills_${escapeHtml(s.package_name)}" class="drawer-tool-pills">
                  ${allPillsHtml}
                </div>
              </div>
            `;
        }
        
        toolsHtml = initialPillsHtml + toggleBtnHtml + drawerHtml;
      }

      const title = s.display_name || s.package_name;
      const showPkgName = title !== s.package_name;

      const transportTag = s.transport === 'sse' ? '🌐 Remote SSE Gateway' : '🖥️ Local Stdio';
      let supplyChainBadge = "";
      if (s.is_unpublished || s.repo_http_status === 404 || s.archival_reason) {
          supplyChainBadge = `<span class="badge badge-danger">⚠️ Repo 404 / Archived</span>`;
      }
      
      let primitivesHtml = `<div class="primitives-tally">🔧 ${s.tools_count || 0} Tools • 📄 ${s.prompts_count || 0} Prompts • 📦 ${s.resources_count || 0} Resources</div>`;
      
      let envVarsHtml = "";
      if (s.required_env_vars && s.required_env_vars.length > 0) {
          envVarsHtml = `<div class="env-vars-tag">Required Secrets: ${s.required_env_vars.map(e => `<code>🔑 ${escapeHtml(e)}</code>`).join(", ")}</div>`;
      }
      
      let fpBadge = "";
      if (s.toolset_canonical_hash) {
          const cleanHash = s.toolset_canonical_hash.replace(/^sha256:/, '');
          fpBadge = `<div class="fp-badge" role="button" tabindex="0" onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();this.click();}" style="cursor: pointer;" data-copy-hash="${escapeHtml(s.toolset_canonical_hash)}">🔑 sha256:${escapeHtml(cleanHash.substring(0, 8))}...<span class="tooltip" style="display:none;">Copy</span></div>`;
      }

      return `
        <article class="server-card" data-pkg="${escapeHtml(s.package_name)}" data-shard="${escapeHtml(s.shard_file || "")}" tabindex="0">
          <div class="server-card-header">
            <div>
              <h3 class="server-title">${escapeHtml(title)}</h3>
              ${showPkgName ? `<span class="server-pkg-name">${escapeHtml(s.package_name)}</span>` : ""}
            </div>
            <div class="card-badges">
              <span class="badge badge-eco">${escapeHtml(s.ecosystem)}</span>
              <span class="badge ${riskClass}">Risk: ${escapeHtml(compRisk)}</span>
              <span class="badge badge-transport">${escapeHtml(transportTag)}</span>
              ${supplyChainBadge}
              ${fpBadge}
            </div>
          </div>

          <div class="server-status-row">
            ${vulnStatusBadge}
            ${dualAxisBadges}
            ${safeVerBadge}
            ${primitivesHtml}
            ${envVarsHtml}
          </div>

          <p class="server-desc">${escapeHtml(s.description || "No description provided.")}</p>

          <div class="server-security-comment">
            🛡️ ${escapeHtml(s.security_summary || "Automated capability security assessment applied.")}
          </div>

          <div class="server-tools-row">
            ${toolsHtml}
          </div>

          <div class="server-card-footer">
            <div class="card-links">
              ${s.repository_url ? `<a href="${escapeHtml(s.repository_url)}" target="_blank" rel="noopener" class="card-link">📁 Repo</a>` : ""}
              ${s.homepage_url ? `<a href="${escapeHtml(s.homepage_url)}" target="_blank" rel="noopener" class="card-link">🌐 Home</a>` : ""}
            </div>
            <div class="quick-copy-group">
              <button type="button" class="${basketBtnClass}" ${basketBtnAttr}>${basketBtnText}</button>
              <button type="button" class="btn btn-quick-copy" data-client="claude" data-pkg="${escapeHtml(s.package_name)}">📋 Claude</button>
              <button type="button" class="btn btn-quick-copy" data-client="cursor" data-pkg="${escapeHtml(s.package_name)}">📋 Cursor</button>
              <button type="button" class="btn btn-inspect" data-pkg="${escapeHtml(s.package_name)}" data-shard="${escapeHtml(s.shard_file || "")}">
                🔍 Inspect Server & Versions
              </button>
            </div>
          </div>
        </article>
      `;
    }).join("");

    if (append) {
        el.serversContainer.insertAdjacentHTML("beforeend", html);
    } else {
        el.serversContainer.innerHTML = html;
    }

    // Attach click handlers to Inspect buttons
    el.serversContainer.querySelectorAll(".btn-inspect").forEach((btn) => {
      btn.addEventListener("click", () => openServerModal(btn.dataset.pkg, btn.dataset.shard));
    });

    // 1-Click Card Surface Inspection Event Delegation
    el.serversContainer.querySelectorAll(".server-card").forEach((card) => {
      card.addEventListener("click", (e) => {
        // Ignore clicks on nested interactive elements
        if (e.target.closest("button, a, input, [role='button'], .drawer-toggle-btn, .fp-badge, .tool-pill")) {
          return;
        }
        openServerModal(card.dataset.pkg, card.dataset.shard);
      });
      card.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          if (e.target === card) {
            openServerModal(card.dataset.pkg, card.dataset.shard);
          }
        }
      });
    });

    if (visibleCardsCount < filteredServers.length) {
       setupIntersectionObserver();
    }
  }

  function setupIntersectionObserver() {
    if (intersectionObserver) {
      intersectionObserver.disconnect();
    }
    const sentinel = document.getElementById("scroll-sentinel");
    if (!sentinel) return;
    sentinel.style.display = "block";
    
    intersectionObserver = new IntersectionObserver((entries) => {
      if (entries[0].isIntersecting) {
        renderDirectoryCards(true);
      }
    }, { rootMargin: '200px' });
    
    intersectionObserver.observe(sentinel);
    
    // Quick copy delegate
    el.serversContainer.querySelectorAll(".btn-quick-copy").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        const client = e.target.dataset.client;
        const pkgName = e.target.dataset.pkg;
        const s = catalogIndex.find(x => x.package_name === pkgName);
        if (!s) return;
        
        const pinVer = s.recommended_safe_version || s.latest_version || "latest";
        const eco = (s.ecosystem || "").toLowerCase();
        let cmd = pkgName;
        let args = [];

        if (eco === "npm") {
          cmd = "npx";
          args = ["-y", `${pkgName}@${pinVer}`];
        } else if (eco === "pypi") {
          cmd = "uvx";
          args = [`${pkgName}==${pinVer}`];
        }

        let configObj = {};
        if (client === "claude" || client === "cursor") {
          configObj = {
            mcpServers: {
              [pkgName]: {
                command: cmd,
                args: args,
              }
            }
          };
        }
        
        const jsonStr = JSON.stringify(configObj, null, 2);
        navigator.clipboard.writeText(jsonStr).then(() => {
          const origText = e.target.textContent;
          e.target.textContent = "✅ Copied!";
          setTimeout(() => {
            e.target.textContent = origText;
          }, 1800);
        });
      });
    });
  }

  // Deep-Dive Modal with On-Demand Sharding
  window.openInspectorModal = function(pkgName, toolName) {
    const s = catalogIndex.find(x => x.package_name === pkgName);
    openServerModal(pkgName, s ? s.shard_file : null);
    setTimeout(() => {
      const toolHeader = Array.from(document.querySelectorAll(".tool-name")).find(el => el.textContent.includes(toolName));
      if (toolHeader) {
        toolHeader.scrollIntoView({ behavior: "smooth", block: "center" });
        toolHeader.closest(".tool-signature-card").style.backgroundColor = "rgba(59, 130, 246, 0.1)";
        setTimeout(() => toolHeader.closest(".tool-signature-card").style.backgroundColor = "", 2000);
      }
    }, 500);
  };

  async function openServerModal(pkgName, shardFile, push = true) {
    el.modalServerTitle.textContent = "Loading server details...";
    el.modalServerPkg.textContent = pkgName;
    el.modalVersionPills.innerHTML = '<span class="loading-inline">Fetching shard data...</span>';
    
    // Reset modal tool search when opening the modal
    const modalToolSearch = document.getElementById("modalToolSearch");
    if (modalToolSearch) {
      modalToolSearch.value = "";
    }
    const countSpan = document.getElementById("modalToolSearchCount");
    if (countSpan) {
      countSpan.textContent = "";
    }
    
    el.serverModal.showModal();

    try {
      let shardData = shardCache.get(shardFile);
      if (!shardData && shardFile) {
        const res = await fetch(`data/shards/${shardFile}`);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        shardData = await res.json();
        shardCache.set(shardFile, shardData);
      }

      const server = shardData ? shardData[pkgName] : null;
      if (!server) {
        throw new Error(`Package ${pkgName} not found in shard ${shardFile}`);
      }

      currentInspectedServer = server;
      renderServerModalDetails(server);
    } catch (err) {
      console.error("Failed to load shard details:", err);
      el.modalServerTitle.textContent = pkgName;
      el.modalVersionPills.innerHTML = `<div class="error-msg">Failed to load detailed shard for ${escapeHtml(pkgName)}.<br><br></div>`;
      const retryBtn = document.createElement("button");
      retryBtn.className = "btn btn-inspect";
      retryBtn.textContent = "Retry Fetch";
      retryBtn.onclick = () => openServerModal(pkgName, shardFile);
      el.modalVersionPills.querySelector(".error-msg").appendChild(retryBtn);
    }
  }

  function renderServerModalDetails(server) {
    const title = server.display_name || server.package_name;
    el.modalServerTitle.textContent = title;
    el.modalServerPkg.textContent = server.purl || `pkg:${server.ecosystem}/${server.package_name}`;

    // Risk tier & Status
    const compRisk = getServerCompositeRisk(server);
    el.modalServerRisk.textContent = `Risk: ${compRisk}`;
    el.modalServerRisk.className = `badge risk-${compRisk.toLowerCase()}`;

    if (server.is_malicious || server.composite_risk_tier === "MALICIOUS") {
      el.modalServerStatus.textContent = "☠️ MALICIOUS / BACKDOORED";
      el.modalServerStatus.className = "badge badge-danger";
    } else if (server.is_vulnerable) {
      el.modalServerStatus.textContent = "🔴 Contains Vulnerable Versions";
      el.modalServerStatus.className = "badge badge-danger";
    } else {
      el.modalServerStatus.textContent = "🟢 100% Clean Releases";
      el.modalServerStatus.className = "badge badge-success";
    }

    // Insert malicious callout if applicable
    const existingCallout = document.getElementById("malicious-callout-container");
    if (existingCallout) existingCallout.remove();

    if (server.is_malicious || server.composite_risk_tier === "MALICIOUS") {
       const calloutHtml = `<div id="malicious-callout-container" class="malicious-callout">
         <strong>☠️ CRITICAL ALERT: MALICIOUS SUPPLY CHAIN PACKAGE DETECTED</strong><br/>
         Advisory: ${escapeHtml(server.malicious_advisory_id || 'Unknown')}<br/>
         The OpenSSF has flagged this package as deliberate MALWARE. Do not execute or add to configuration basket.
       </div>`;
       el.modalServerTitle.insertAdjacentHTML('afterend', calloutHtml);
    }

    // Identify if catalogIndex server info indicates destructive tools
    const catalogEntry = catalogIndex.find(s => s.package_name === server.package_name);
    if (catalogEntry && catalogEntry.protocol_hints && catalogEntry.protocol_hints.has_destructive) {
      el.modalServerDestructive.innerHTML = `<span class="badge badge-warning" title="Server exports tools with destructive capabilities">⚠️ Contains Destructive Tools</span>`;
      el.modalServerDestructive.style.display = "inline-flex";
    } else {
      el.modalServerDestructive.innerHTML = "";
      el.modalServerDestructive.style.display = "none";
    }

    el.modalServerEco.textContent = `Ecosystem: ${server.ecosystem}`;
    el.modalServerLicense.textContent = `License: ${server.license || "None specified"}`;
    el.modalServerAuthor.textContent = `Author: ${server.author || "Unknown"}`;

    if (server.repository_url) {
      el.modalServerRepo.href = server.repository_url;
      el.modalServerRepo.style.display = "inline-flex";
    } else {
      el.modalServerRepo.style.display = "none";
    }

    if (server.homepage_url) {
      el.modalServerHomepage.href = server.homepage_url;
      el.modalServerHomepage.style.display = "inline-flex";
    } else {
      el.modalServerHomepage.style.display = "none";
    }

    el.modalSecurityComment.textContent = server.security_summary || "Automated capability and version security profile attached.";

    const dualAxisContainer = document.getElementById("modal-dual-axis-container");
    if (dualAxisContainer) {
      if (server.dual_axis_assessment) {
        const da = server.dual_axis_assessment;
        
        let protocolHtml = `<div>N/A</div>`;
        if (da.protocol_trust) {
          const pt = da.protocol_trust;
          const riskTier = pt.tool_risk_tier || "LOW";
          protocolHtml = `
            <div style="margin-bottom: 1rem;">
              <strong>Tool Risk Tier:</strong> <span class="badge badge-protocol-${riskTier.toLowerCase()}">${riskTier}</span><br/>
              <strong>Risk Score:</strong> ${pt.risk_score || 0}<br/>
              <strong>Capability Profile:</strong> ${escapeHtml(pt.capability_profile || "Unknown")}<br/>
              <strong>Authenticity:</strong> ${pt.authenticity_verified ? "✅ Verified" : "❌ Unverified"}
            </div>
          `;
        }

        let supplyHtml = `<div>N/A</div>`;
        if (da.supply_chain_hygiene) {
          const sc = da.supply_chain_hygiene;
          const status = sc.hygiene_status || "UNKNOWN";
          const vulnList = (sc.vulnerabilities || []).map(v => `<li>${escapeHtml(v)}</li>`).join("");
          supplyHtml = `
            <div>
              <strong>Hygiene Status:</strong> ${escapeHtml(status)}<br/>
              <strong>CVE Count:</strong> ${sc.vulnerabilities ? sc.vulnerabilities.length : 0}<br/>
              <strong>Max CVSS:</strong> ${sc.cvss_max || 0.0}<br/>
              ${vulnList ? `<ul style="margin-top:0.5rem; margin-bottom:0; font-size:0.9rem;">${vulnList}</ul>` : `<div style="color:var(--text-muted); font-size:0.9rem;">No vulnerable dependencies.</div>`}
            </div>
          `;
        }

        dualAxisContainer.innerHTML = `
          <h3>⚖️ Dual-Axis Assessment: ${da.status || "UNKNOWN"}</h3>
          <div style="display: flex; gap: 2rem; margin-top: 1rem; flex-wrap: wrap;">
            <div style="flex: 1; min-width: 250px; background: var(--bg-secondary); padding: 1rem; border-radius: 8px; border: 1px solid var(--border-color);">
              <h4 style="margin-top: 0;">🛡️ Protocol Trust</h4>
              ${protocolHtml}
            </div>
            <div style="flex: 1; min-width: 250px; background: var(--bg-secondary); padding: 1rem; border-radius: 8px; border: 1px solid var(--border-color);">
              <h4 style="margin-top: 0;">📦 Supply Chain Hygiene</h4>
              ${supplyHtml}
            </div>
          </div>
        `;
        dualAxisContainer.style.display = "block";
      } else {
        dualAxisContainer.innerHTML = "";
        dualAxisContainer.style.display = "none";
      }
    }

    // Version Selector Pills
    const versions = server.versions || [];
    if (versions.length === 0) {
      el.modalVersionPills.innerHTML = '<span class="empty-inline">No discrete version history available.</span>';
      selectVersion(null);
      return;
    }

    // Default to recommended safe version or latest
    const defaultVer = server.recommended_safe_version
      ? versions.find((v) => v.version === server.recommended_safe_version) || versions[versions.length - 1]
      : versions[versions.length - 1];

    el.modalVersionPills.innerHTML = versions.map((v) => {
      const isVuln = v.is_vulnerable;
      const isRec = server.recommended_safe_version && v.version === server.recommended_safe_version;
      let badge = isVuln ? "🔴" : "🟢";
      let extra = isRec ? " (Recommended)" : "";
      return `
        <button type="button" class="version-pill ${isVuln ? "pill-vuln" : "pill-safe"} ${v === defaultVer ? "active" : ""}" data-ver="${escapeHtml(v.version)}">
          ${badge} v${escapeHtml(v.version)}${extra}
        </button>
      `;
    }).join("");

    el.modalVersionPills.querySelectorAll(".version-pill").forEach((btn) => {
      btn.addEventListener("click", () => {
        el.modalVersionPills.querySelectorAll(".version-pill").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        const found = versions.find((v) => v.version === btn.dataset.ver);
        selectVersion(found);
      });
    });

    selectVersion(defaultVer);

    // Setup Exporter Pinned Version
    const pinVer = server.recommended_safe_version || server.latest_version || "latest";
    el.exporterPinnedVersion.textContent = `v${pinVer}`;
    exportConfig("claude", true); // preview only
  }

  function selectVersion(v, push = true) {
    if (push && el.serverModal.open) {
      const url = new URL(window.location);
      url.searchParams.set('version', v.version);
      history.replaceState(null, '', url);
    }
    
    // Reset modal tool search when selecting a new version
    const modalToolSearch = document.getElementById("modalToolSearch");
    if (modalToolSearch) {
      modalToolSearch.value = "";
    }
    const countSpan = document.getElementById("modalToolSearchCount");
    if (countSpan) {
      countSpan.textContent = "";
    }

    // Setup comparator toolbar
    if (currentInspectedServer && currentInspectedServer.versions && currentInspectedServer.versions.length > 1) {
      el.versionComparatorToolbar.style.display = "flex";
      el.currentCompareVersion.textContent = v ? `v${v.version}` : "v...";
      
      // Preserve currently selected baseline if it's still valid
      let currentBase = el.compareBaseSelect.value;
      
      // Populate select
      let optionsHtml = '';
      let hasPrev = false;
      const allVers = [...currentInspectedServer.versions].reverse(); // newest first
      
      for (let i = 0; i < allVers.length; i++) {
        const ver = allVers[i];
        if (v && ver.version === v.version) {
          // If this is the currently selected target, the "previous" is i+1
          if (i + 1 < allVers.length) {
             optionsHtml = `<option value="prev">Previous Version (v${escapeHtml(allVers[i+1].version)})</option>` + optionsHtml;
             hasPrev = true;
          }
          continue; 
        }
        optionsHtml += `<option value="${escapeHtml(ver.version)}">v${escapeHtml(ver.version)}</option>`;
      }
      
      if (!hasPrev) {
         optionsHtml = `<option value="prev" disabled>No Previous Version</option>` + optionsHtml;
      }
      
      el.compareBaseSelect.innerHTML = optionsHtml;
      
      if (currentBase && Array.from(el.compareBaseSelect.options).some(o => o.value === currentBase)) {
        el.compareBaseSelect.value = currentBase;
      } else {
        el.compareBaseSelect.value = "prev";
      }
      
    } else {
      el.versionComparatorToolbar.style.display = "none";
    }
    // Reset sub-tabs to tools

    const toolsTabBtn = document.querySelector('.primitive-tab-btn:nth-child(1)');
    if (toolsTabBtn) {
        document.getElementById('modal-tools-container').style.display='block';
        const promptsContainer = document.getElementById('modal-prompts-container');
        if (promptsContainer) promptsContainer.style.display='none';
        const resourcesContainer = document.getElementById('modal-resources-container');
        if (resourcesContainer) resourcesContainer.style.display='none';
        const connsContainer = document.getElementById('modal-connections-container');
        if (connsContainer) connsContainer.style.display='none';
        document.querySelectorAll('.primitive-tab-btn').forEach(b => b.classList.remove('active'));
        toolsTabBtn.classList.add('active');
    }

    // Update URL query param for deep linking without reloading
    if (currentInspectedServer && v) {
      const url = new URL(window.location);
      url.searchParams.set('server', currentInspectedServer.package_name);
      url.searchParams.set('version', v.version);
      window.history.replaceState({}, '', url);
    } else if (!currentInspectedServer) {
      const url = new URL(window.location);
      url.searchParams.delete('server');
      url.searchParams.delete('version');
      window.history.replaceState({}, '', url);
    }
    currentInspectedVersion = v;
    if (!v) {
      el.selectedVersionLabel.textContent = "N/A";
      el.selectedVersionBadge.textContent = "UNKNOWN";
      el.selectedVersionBadge.className = "badge";
      el.selectedVersionVulnContainer.innerHTML = '<p class="empty-state">No version data available.</p>';
      el.modalCanonicalHash.textContent = "hash: none";
      el.toolsCountLabel.textContent = "0";
      el.modalToolsContainer.innerHTML = "";
      return;
    }

    el.selectedVersionLabel.textContent = `v${v.version}`;
    if (v.is_vulnerable) {
      el.selectedVersionBadge.textContent = `🔴 VULNERABLE (${v.advisories?.length || 1} CVEs)`;
      el.selectedVersionBadge.className = "badge badge-danger";
    } else {
      el.selectedVersionBadge.textContent = "🟢 CLEAN / SAFE";
      el.selectedVersionBadge.className = "badge badge-success";
    }

    // Version Vulnerability Matrix
    const advs = v.advisories || [];
    
    // Remediation box logic
    let remediationHtml = "";
    if (v.is_vulnerable && currentInspectedServer) {
      const recVer = currentInspectedServer.recommended_safe_version;
      const eco = currentInspectedServer.ecosystem || "";
      const pkgName = currentInspectedServer.package_name || "";
      const envVars = v.required_env_vars || currentInspectedServer.required_env_vars || [];
      
      if (recVer) {
        const recVersionEntry = Array.isArray(currentInspectedServer.versions)
          ? currentInspectedServer.versions.find((ver) => ver && ver.version === recVer)
          : null;
        const recRecipe = buildInstallRecipeData(
          eco,
          pkgName,
          recVer,
          envVars,
          Boolean(recVersionEntry && recVersionEntry.is_vulnerable)
        );
        const upgradeCmd = recRecipe
          ? recRecipe.cliCommand
          : `Update ${pkgName} to v${recVer}`;
        
        remediationHtml = `
          <div class="remediation-box">
            <strong>⚠️ Remediation: Update to version ${escapeHtml(recVer)} or higher to resolve this issue.</strong>
            <div class="remediation-command-wrap">
              <code id="remediation-cmd-text">${escapeHtml(upgradeCmd)}</code>
              <button type="button" class="btn-copy-cmd" id="btn-copy-remediation" aria-label="Copy remediation upgrade command">Copy Command</button>
            </div>
          </div>
        `;
      } else {
        remediationHtml = `
          <div class="remediation-box">
            <strong>⚠️ No fixed version available upstream yet</strong>
            <p>Consider applying sandbox isolation rules or disabling affected tools.</p>
          </div>
        `;
      }
    }
    
    if (advs.length > 0) {
      el.selectedVersionVulnContainer.innerHTML = `
        <div class="version-vuln-matrix">
          ${advs.map((adv) => {
            const urls = typeof resolveAdvisorySourceUrls === "function" ? resolveAdvisorySourceUrls(adv.id, adv.aliases) : {};
            const primaryUrl = urls.cve || urls.ghsa || urls.osv || `https://osv.dev/vulnerability/${encodeURIComponent(adv.id || "")}`;
            
            let sourceLinksHtml = "";
            if (urls.cve) sourceLinksHtml += `<a href="${urls.cve}" target="_blank" rel="noopener" class="source-link-pill">CVE.org ↗</a>`;
            if (urls.nvd) sourceLinksHtml += `<a href="${urls.nvd}" target="_blank" rel="noopener" class="source-link-pill">NIST NVD ↗</a>`;
            if (urls.ghsa) sourceLinksHtml += `<a href="${urls.ghsa}" target="_blank" rel="noopener" class="source-link-pill">GitHub GHSA ↗</a>`;
            if (urls.osv) sourceLinksHtml += `<a href="${urls.osv}" target="_blank" rel="noopener" class="source-link-pill">OSV.dev ↗</a>`;

            const rawSev = (adv.severity && adv.severity !== "UNKNOWN") ? adv.severity : "CRITICAL";
            const sevBadgeClass = rawSev.toLowerCase() === "critical" ? "badge badge-critical" : `badge risk-${rawSev.toLowerCase()}`;

            return `
            <div class="vuln-matrix-item">
              <div class="vuln-matrix-header">
                <a href="${primaryUrl}" target="_blank" rel="noopener" class="badge badge-danger cve-link-badge" title="View official advisory source">🔗 ${escapeHtml(adv.id || "CVE")} ↗</a>
                <span class="${sevBadgeClass}">Severity: ${escapeHtml(rawSev)}</span>
                ${adv.cvss_score ? `<span class="badge">CVSS: ${escapeHtml(String(adv.cvss_score))}</span>` : ""}
                ${adv.owasp_mcp_category ? `<span class="badge badge-eco">${escapeHtml(adv.owasp_mcp_category)}</span>` : ""}
              </div>
              <p class="vuln-summary">${escapeHtml(adv.summary || "Security vulnerability affects this version release.")}</p>
              ${sourceLinksHtml ? `
                <div class="vuln-source-provenance">
                  <span class="source-provenance-label">🔗 Advisory Sources:</span>
                  ${sourceLinksHtml}
                </div>
              ` : ""}
              ${adv.vulnerable_tools && adv.vulnerable_tools.length > 0 ? `
                <div class="vuln-tools-tag-row">
                  <strong>Affected Tools:</strong>
                  ${adv.vulnerable_tools.map((t) => `<span class="tool-tag tool-tag-danger" data-pkg="${escapeHtml(currentInspectedServer.package_name)}" data-tool="${escapeHtml(t)}">⚠️ ${escapeHtml(t)}</span>`).join("")}
                </div>
              ` : ""}
            </div>
            `;
          }).join("")}
        </div>
        ${remediationHtml}
      `;
      
      const copyBtn = document.getElementById("btn-copy-remediation");
      if (copyBtn) {
        copyBtn.addEventListener("click", () => {
          const cmdEl = document.getElementById("remediation-cmd-text");
          if (!cmdEl) return;
          const cmdText = cmdEl.textContent || "";
          const originalText = copyBtn.textContent;
          const onSuccess = () => {
            copyBtn.textContent = "Copied!";
            copyBtn.style.backgroundColor = "#10b981";
            copyBtn.style.color = "#fff";
            setTimeout(() => {
              copyBtn.textContent = originalText;
              copyBtn.style.backgroundColor = "";
              copyBtn.style.color = "";
            }, 2000);
          };
          const onFailure = () => {
            copyBtn.textContent = "Copy failed";
            setTimeout(() => {
              copyBtn.textContent = originalText;
            }, 2000);
          };
          copyTextToClipboard(cmdText, onSuccess, onFailure);
        });
      }
      
    } else if (v.is_vulnerable) {
      el.selectedVersionVulnContainer.innerHTML = remediationHtml || `
        <div class="remediation-box">
          <strong>⚠️ Vulnerable release detected</strong>
          <p>Do not install version <code>${escapeHtml(v.version)}</code> without reviewing upstream advisories.</p>
        </div>
      `;
    } else {
      const safeEnvVars = v.required_env_vars || (currentInspectedServer && currentInspectedServer.required_env_vars) || [];
      const recipe = currentInspectedServer
        ? buildInstallRecipeData(
            currentInspectedServer.ecosystem || "",
            currentInspectedServer.package_name || "",
            v.version || "",
            safeEnvVars,
            Boolean(v.is_vulnerable)
          )
        : null;
      el.selectedVersionVulnContainer.innerHTML = `
        <div class="safe-release-banner">
          <span class="safe-icon">✅</span>
          <div>
            <strong>Clean Release:</strong>
            <p>Version <code>${escapeHtml(v.version)}</code> is not affected by any known OSV or CVE security advisories.</p>
          </div>
        </div>
        ${recipe ? renderInstallRecipesHtml(recipe) : ""}
      `;
      if (recipe) {
        bindInstallRecipeEvents(el.selectedVersionVulnContainer);
      }
    }

    // Tools & Parameters Table
    const modalHashValue = v.toolset_canonical_hash || "";
    el.modalCanonicalHash.innerHTML = `<span class="verified-contract">🛡️ Verified Toolset Contract</span> <span class="modal-canonical-hash-copy" style="cursor: pointer;" data-copy-hash="${escapeHtml(modalHashValue)}">hash: ${escapeHtml(modalHashValue || "none")}</span>`;

    // Render diff summary if baseline is selected
    if (el.versionComparatorToolbar.style.display !== "none" && el.compareBaseSelect.value) {
      let baseVersionString = el.compareBaseSelect.value;
      if (baseVersionString === "prev") {
        const allVers = [...currentInspectedServer.versions].reverse();
        const idx = allVers.findIndex(ver => ver.version === v.version);
        if (idx >= 0 && idx + 1 < allVers.length) {
          baseVersionString = allVers[idx + 1].version;
        } else {
          baseVersionString = null;
        }
      }

      if (baseVersionString) {
        const baseV = currentInspectedServer.versions.find(x => x.version === baseVersionString);
        if (baseV) {
          let addedTools = 0;
          let removedTools = 0;
          let modParams = 0;
          let fixedCves = 0;
          let newCves = 0;
          let baseHash = baseV.toolset_canonical_hash || "none";
          let targetHash = v.toolset_canonical_hash || "none";
          
          const targetTools = v.tools || [];
          const baseTools = baseV.tools || [];
          
          const targetToolNames = new Set(targetTools.map(t => t.name));
          const baseToolNames = new Set(baseTools.map(t => t.name));
          
          targetTools.forEach(t => {
            if (!baseToolNames.has(t.name)) {
              addedTools++;
            } else {
              const bTool = baseTools.find(bt => bt.name === t.name);
              if (bTool) {
                const tParams = JSON.stringify(t.parameters || []);
                const bParams = JSON.stringify(bTool.parameters || []);
                if (tParams !== bParams) modParams++;
              }
            }
          });
          
          baseTools.forEach(t => {
            if (!targetToolNames.has(t.name)) removedTools++;
          });
          
          const targetCves = new Set((v.advisories || []).map(a => a.id));
          const baseCves = new Set((baseV.advisories || []).map(a => a.id));
          
          baseCves.forEach(c => {
            if (!targetCves.has(c)) fixedCves++;
          });
          
          targetCves.forEach(c => {
            if (!baseCves.has(c)) newCves++;
          });
          
          let hashHtml = "";
          if (!(baseHash === 'none' && targetHash === 'none')) {
            hashHtml = `
            <div class="diff-hash">
              <span class="hash-trans">${baseHash.replace('sha256:', '')} ➔ ${targetHash.replace('sha256:', '')}</span>
            </div>
            `;
          }

          el.diffSummaryRow.innerHTML = `
            <div class="diff-pills">
              <span class="diff-pill diff-added">+ ${addedTools} Added Tools</span>
              <span class="diff-pill diff-removed">- ${removedTools} Removed Tools</span>
              <span class="diff-pill diff-modified">Δ ${modParams} Modified Parameters</span>
              <span class="diff-pill diff-fixed">🛡️ ${fixedCves} Fixed Vulnerabilities</span>
              ${newCves > 0 ? `<span class="diff-pill diff-newcve">🔴 ${newCves} New CVEs</span>` : ''}
            </div>
            ${hashHtml}
          `;
          el.diffSummaryRow.style.display = "flex";
        } else {
          el.diffSummaryRow.style.display = "none";
        }
      } else {
        el.diffSummaryRow.style.display = "none";
      }
    } else {
      el.diffSummaryRow.style.display = "none";
    }
    
    // Tools
    const tools = v.tools || [];
    el.toolsCountLabel.textContent = String(tools.length);
    
    // Prompts
    const prompts = v.prompts || [];
    const promptsTab = document.getElementById("modal-prompts-container");
    if (promptsTab) {
        document.getElementById("prompts-count-label").textContent = String(prompts.length);
        if (prompts.length === 0) {
            promptsTab.innerHTML = `<p class="empty-state">No extracted prompt signatures for version ${escapeHtml(v.version)}.</p>`;
        } else {
            promptsTab.innerHTML = prompts.map(p => {
                const argsHtml = (p.arguments || []).map(a => `<tr><td><code>${escapeHtml(a.name)}</code></td><td>${a.required ? 'Yes' : 'No'}</td><td>${escapeHtml(a.description || '-')}</td></tr>`).join("");
                return `
                <div class="tool-signature-card">
                  <h5 class="tool-name">📄 ${escapeHtml(p.name)}</h5>
                  <p class="tool-desc">${escapeHtml(p.description || "No description.")}</p>
                  ${argsHtml ? `<table class="params-table"><thead><tr><th>Arg</th><th>Required</th><th>Description</th></tr></thead><tbody>${argsHtml}</tbody></table>` : ""}
                </div>`;
            }).join("");
        }
    }
    
    // Resources
    const resources = v.resources || [];
    const resourcesTab = document.getElementById("modal-resources-container");
    if (resourcesTab) {
        document.getElementById("resources-count-label").textContent = String(resources.length);
        if (resources.length === 0) {
            resourcesTab.innerHTML = `<p class="empty-state">No extracted resource signatures for version ${escapeHtml(v.version)}.</p>`;
        } else {
            resourcesTab.innerHTML = resources.map(r => `
                <div class="tool-signature-card">
                  <h5 class="tool-name">📦 ${escapeHtml(r.name)}</h5>
                  <p class="tool-desc">${escapeHtml(r.description || "No description.")}</p>
                  <p><strong>URI Template:</strong> <code>${escapeHtml(r.uriTemplate)}</code></p>
                </div>
            `).join("");
        }
    }
    
    // Env vars display inside modal
    const modalEnvContainer = document.getElementById("modal-env-vars-container");
    if (modalEnvContainer) {
        if (v.required_env_vars && v.required_env_vars.length > 0) {
            modalEnvContainer.innerHTML = `<strong>Required Environment Variables:</strong> ` + v.required_env_vars.map(e => `<code>🔑 ${escapeHtml(e)}</code>`).join(", ");
            modalEnvContainer.style.display = "block";
        } else {
            modalEnvContainer.style.display = "none";
        }
    }


    // Connections / Endpoints & Schema
    const connections = (v && v.connections && v.connections.length > 0) ? v.connections : ((currentInspectedServer && currentInspectedServer.connections && currentInspectedServer.connections.length > 0) ? currentInspectedServer.connections : []);
    
    const connsCountLabel = document.getElementById('connections-count-label');
    if (connsCountLabel) connsCountLabel.textContent = String(connections.length);
    
    const connsContainer = document.getElementById('modal-connections-container');
    if (connsContainer) {
      if (connections.length === 0) {
        connsContainer.innerHTML = '<div class="connection-card"><div class="connection-header"><span class="badge badge-info">🖥️ Process Transport (stdio)</span></div><p class="connection-desc">This server operates via standard input/output (stdio) process execution.</p></div>';
      } else {
        connsContainer.innerHTML = connections.map(conn => {
          let html = '<div class="connection-card">';
          html += `<div class="connection-header"><span class="badge badge-info">🔗 ${escapeHtml(conn.type || 'stdio')}</span></div>`;
          
          if (conn.deploymentUrl) {
            // Using a simple replace to avoid issues with single quotes in URLs breaking JS onclick handler
            const safeUrlStr = conn.deploymentUrl.replace(/'/g, "\\'");
            html += `<div class="connection-url-box">
              <code>${escapeHtml(conn.deploymentUrl)}</code>
              <button class="btn btn-sm" onclick="navigator.clipboard.writeText('${safeUrlStr}')">Copy</button>
            </div>`;
            if (conn.deploymentUrl.startsWith('http://')) {
              html += '<div class="unencrypted-transport-warning">⚠️ Unencrypted HTTP Transport: Risk of credential and prompt interception in transit.</div>';
            }
          }
          
          const authType = conn.auth || conn.authentication || conn.authType;
          if (authType) {
            html += `<div class="connection-auth-badge"><span class="badge badge-warning">🔒 Auth: ${escapeHtml(authType)}</span></div>`;
          }
          
          if (conn.configSchema && conn.configSchema.properties) {
            const reqKeys = conn.configSchema.required || [];
            html += `<table class="config-params-table">
              <thead><tr><th>Parameter</th><th>Type</th><th>Required</th><th>Description</th></tr></thead>
              <tbody>`;
            
            for (const [key, prop] of Object.entries(conn.configSchema.properties)) {
              const isReq = reqKeys.includes(key);
              html += `<tr>
                <td><code>${escapeHtml(key)}</code></td>
                <td>${escapeHtml(prop.type || 'string')}</td>
                <td>${isReq ? 'Yes' : 'No'}</td>
                <td>${escapeHtml(prop.description || '-')}</td>
              </tr>`;
            }
            
            html += `</tbody></table>`;
          }
          
          html += '</div>';
          return html;
        }).join("");
      }
    }

    if (tools.length === 0) {
      el.modalToolsContainer.innerHTML = `<p class="empty-state">No extracted tool signatures for version ${escapeHtml(v.version)}.</p>`;
      return;
    }

    el.modalToolsContainer.innerHTML = tools.map((tool) => {
      const riskClass = `risk-${(tool.risk_tier || "low").toLowerCase()}`;
      const params = tool.parameters || [];

      // Protocol Hint Badges
      const hints = tool.annotations || {};
      let hintBadges = [];
      if (hints.readOnlyHint) {
        hintBadges.push(`<span class="badge badge-hint badge-readonly" title="Declared safe read-only operation">🛡️ Read-Only</span>`);
      }
      if (hints.destructiveHint) {
        hintBadges.push(`<span class="badge badge-hint badge-destructive" title="Declared destructive operation (modifies/deletes state)">⚠️ Destructive</span>`);
      }
      if (hints.idempotentHint) {
        hintBadges.push(`<span class="badge badge-hint badge-idempotent" title="Declared idempotent operation (safe to repeat)">🔄 Idempotent</span>`);
      }
      if (hints.openWorldHint) {
        hintBadges.push(`<span class="badge badge-hint badge-openworld" title="Declared open-world interaction (fetches external network data)">🌍 Open World</span>`);
      }

      // Parameter Schema Table
      const paramTableRows = params.map((p) => `
        <tr>
          <td><code>${escapeHtml(p.name || "")}</code></td>
          <td><span class="param-type">${escapeHtml(p.type || "string")}</span></td>
          <td>${p.required ? '<span class="param-req">Yes</span>' : '<span class="param-opt">No</span>'}</td>
          <td><code>${escapeHtml(p.default !== null && p.default !== undefined ? JSON.stringify(p.default) : "-")}</code></td>
          <td>${p.enum ? `<code>${escapeHtml(JSON.stringify(p.enum))}</code>` : "-"}</td>
          <td>${escapeHtml(p.description || "-")}</td>
        </tr>
      `).join("");

      return `
        <div class="tool-signature-card">
          <div class="tool-card-top">
            <h5 class="tool-name">🔧 ${escapeHtml(tool.name)}</h5>
            <div class="tool-badges">
              ${hintBadges.join("")}
              <span class="badge ${riskClass}">Risk: ${escapeHtml(tool.risk_tier || "LOW")} (${tool.risk_score || 0})</span>
            </div>
          </div>

          <p class="tool-desc">${escapeHtml(tool.description || "No tool description available.")}</p>

          ${tool.security_comment ? `
            <div class="tool-security-comment">
              🛡️ <strong>Tool Assessment:</strong> ${escapeHtml(tool.security_comment)}
            </div>
          ` : ""}

          <div class="tool-parameters-table-wrap">
            <table class="params-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Type</th>
                  <th>Required</th>
                  <th>Default</th>
                  <th>Enum</th>
                  <th>Description</th>
                </tr>
              </thead>
              <tbody>
                ${paramTableRows.length > 0 ? paramTableRows : '<tr><td colspan="6" class="text-center">No parameters required.</td></tr>'}
              </tbody>
            </table>
          </div>
        </div>
      `;
    }).join("");

  }

  // Safe AI Client Config Exporter
  function exportConfig(client, previewOnly = false) {
    if (!currentInspectedServer) return;
    const server = currentInspectedServer;
    const pinVer = server.recommended_safe_version || server.latest_version || "latest";
    const name = server.package_name;
    const eco = (server.ecosystem || "").toLowerCase();

    let cmd = name;
    let args = [];

    if (eco === "npm") {
      cmd = "npx";
      args = ["-y", `${name}@${pinVer}`];
    } else if (eco === "pypi") {
      cmd = "uvx";
      args = [`${name}==${pinVer}`];
    } else {
      cmd = name;
      args = [];
    }

    let configObj = {};
    if (client === "claude") {
      configObj = {
        mcpServers: {
          [name]: {
            command: cmd,
            args: args,
          },
        },
      };
    } else if (client === "cursor") {
      configObj = {
        mcpServers: {
          [name]: {
            command: cmd,
            args: args,
          },
        },
      };
    } else if (client === "cline") {
      configObj = {
        mcpServers: {
          [name]: {
            command: cmd,
            args: args,
            disabled: false,
            autoApprove: [],
          },
        },
      };
    } else if (client === "zed") {
      configObj = {
        context_servers: [
          name,
        ],
      };
    } else if (client === "windsurf") {
      configObj = {
        mcpServers: {
          [name]: {
            command: cmd,
            args: args,
          },
        },
      };
    }

    const jsonStr = JSON.stringify(configObj, null, 2);
    el.exportPreview.textContent = jsonStr;

    if (!previewOnly) {
      navigator.clipboard.writeText(jsonStr).then(() => {
        el.exportToast.style.display = "block";
        setTimeout(() => {
          el.exportToast.style.display = "none";
        }, 2500);
      }).catch((e) => console.warn("Clipboard write failed:", e));
    }
  }

  function advisoryHasVulnerableTools(adv) {
    if (Array.isArray(adv.database_specific?.vulnerable_tools) && adv.database_specific.vulnerable_tools.length > 0) {
      return true;
    }
    if (Array.isArray(adv.affected)) {
      return adv.affected.some(
        (aff) => Array.isArray(aff.database_specific?.vulnerable_tools) && aff.database_specific.vulnerable_tools.length > 0
      );
    }
    return false;
  }

  // Advisory Feed (Tab 2) Logic
  function applyAdvisoryFilters() {
    filteredAdvisories = allAdvisories.filter((adv) => {
      // Severity Filter
      if (activeAdvisorySeverity !== "ALL") {
        const sev = getSeverity(adv);
        if (sev !== activeAdvisorySeverity) return false;
      }

      // Ecosystem Filter
      if (activeAdvisoryEco !== "ALL") {
        const ecosystems = getEcosystems(adv);
        if (!ecosystems.includes(activeAdvisoryEco)) return false;
      }

      // Has Tools Only Filter
      if (el.filterToolsOnly && el.filterToolsOnly.checked) {
        if (!advisoryHasVulnerableTools(adv)) return false;
      }

      // Search Query
      if (advisorySearchQuery) {
        const q = advisorySearchQuery;
        const inId = (adv.id || "").toLowerCase().includes(q);
        const inSummary = (adv.summary || "").toLowerCase().includes(q);
        const inPkgs = getPackages(adv).some((p) => p.toLowerCase().includes(q));
        if (!inId && !inSummary && !inPkgs) return false;
      }

      return true;
    });

    el.advisoriesResultsCount.textContent = `Showing ${filteredAdvisories.length} of ${allAdvisories.length} advisories`;
    renderAdvisoryCards();
    syncToUrl();
  }

  function getSeverity(adv) {
    if (adv.database_specific?.severity) return adv.database_specific.severity.toUpperCase();
    if (adv.affected?.[0]?.database_specific?.severity) return adv.affected[0].database_specific.severity.toUpperCase();
    return "UNKNOWN";
  }

  function getPackages(adv) {
    if (!adv.affected) return [];
    return adv.affected.map((a) => a.package?.name).filter(Boolean);
  }

  function getEcosystems(adv) {
    if (!adv.affected) return [];
    return adv.affected.map((a) => a.package?.ecosystem).filter(Boolean);
  }

  function renderAdvisoryCards() {
    if (filteredAdvisories.length === 0) {
      el.advisoriesContainer.innerHTML = `<div class="empty-state">No advisories match the current criteria.</div>`;
      return;
    }

    const toRender = filteredAdvisories.slice(0, 500);
    el.advisoriesContainer.innerHTML = toRender.map((adv) => {
      const sev = getSeverity(adv);
      const sevClass = `risk-${sev.toLowerCase()}`;
      const pkgs = getPackages(adv);

let epssHtml = "";
      if (adv.epss_score != null) {
          epssHtml = renderEpssPill(adv.epss_score, adv.epss_percentile);
      }

      return `
        <article class="advisory-card" data-id="${escapeHtml(adv.id)}">
          <div class="advisory-card-header">
            <div>
              <span class="badge ${sevClass}">${escapeHtml(sev)}</span>
              <span class="advisory-id">${escapeHtml(adv.id)}</span>
              ${epssHtml}
            </div>
          </div>
          <h4 class="advisory-summary">${escapeHtml(adv.summary || "No summary available.")}</h4>
          <div class="advisory-pkgs">
            <strong>Packages:</strong> ${pkgs.map((p) => `<code>${escapeHtml(p)}</code>`).join(", ") || "Unknown"}
          </div>
        </article>
      `;
    }).join("");

    el.advisoriesContainer.querySelectorAll(".advisory-card").forEach((card) => {
      card.addEventListener("click", () => openAdvisoryModal(card.dataset.id));
    });
  }

  function openAdvisoryModal(id) {
    const adv = allAdvisories.find((a) => a.id === id);
    if (!adv) return;
    el.modalId.textContent = adv.id;
    const sev = getSeverity(adv);
    el.modalSeverity.textContent = sev;
    el.modalSeverity.className = `badge risk-${sev.toLowerCase()}`;
    el.modalBody.innerHTML = `
      <p><strong>Summary:</strong> ${escapeHtml(adv.summary || "")}</p>
      <p><strong>Details:</strong></p>
      <pre class="advisory-details-pre"><code>${escapeHtml(adv.details || "No details.")}</code></pre>
    `;
    el.modalExternalLink.href = `https://osv.dev/vulnerability/${adv.id}`;
    el.advisoryModal.showModal();
  }


  function renderEpssPill(epssScore, epssPercentile) {
      if (epssScore == null) return "";
      const pct = (epssPercentile * 100).toFixed(1);
      const scorePct = (epssScore * 100).toFixed(1);
      let cls = "epss-low";
      if (epssScore >= 0.35) cls = "epss-danger";
      else if (epssScore >= 0.10) cls = "epss-warning";

      const tooltip = `EPSS: ${scorePct}% probability of exploit in wild within 30 days (${pct}th percentile)`;
      return `<span class="epss-pill ${cls}" title="${tooltip}">📊 EPSS: ${scorePct}% (${pct}%)</span>`;
  }

  function escapeHtml(str) {
    if (str === null || str === undefined) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  // Deterministic, injection-safe install recipe helpers (mirrors src/mcp_vulnerabilities/audit/recipes.py)
  const RECIPE_ECOSYSTEM_ALIASES = {
    npm: "npm",
    node: "npm",
    javascript: "npm",
    typescript: "npm",
    pypi: "pypi",
    python: "pypi",
    pip: "pypi",
    cargo: "cargo",
    crates: "cargo",
    "crates.io": "cargo",
    rust: "cargo",
    go: "go",
    golang: "go",
    maven: "maven",
    java: "maven",
    docker: "docker",
    oci: "docker",
    container: "docker",
  };

  const RECIPE_FLOATING_VERSIONS = new Set([
    "latest", "next", "canary", "nightly", "edge", "dev", "main", "master",
    "head", "trunk", "snapshot", "beta", "alpha", "stable", "lts", "current",
    "default", "unpinned", "unknown", "none", "null",
  ]);

  const RECIPE_FORBIDDEN_RE = /[\x00-\x20\x7f;|&$`()<>\\'\"*?\[\]{}!~#%^=,]/;
  const RECIPE_WILDCARD_RE = /(?:^|\.)[xX](?:$|[._+-])/;
  const RECIPE_DOCKER_FLOATING_TAG_RE = /(?:^|[-._])(?:latest|nightly|edge|canary|snapshot)(?:$|[-._])/i;
  const RECIPE_GO_MAJOR_SUFFIX_RE = /^v(?:[2-9]|[1-9][0-9]+)$/;

  function copyTextToClipboard(text, onSuccess, onFailure) {
    if (typeof navigator !== "undefined" && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(text).then(onSuccess, onFailure);
    } else if (typeof onFailure === "function") {
      onFailure();
    }
  }

  function recipeShellQuote(token) {
    const str = String(token);
    if (/^[A-Za-z0-9._:/@+=-]+$/.test(str)) {
      return str;
    }
    return `'${str.replace(/'/g, `'\\''`)}'`;
  }

  function recipeFormatShell(tokens) {
    return tokens.map(recipeShellQuote).join(" ");
  }

  function buildInstallRecipeData(ecosystem, packageName, version, envVars = [], isVulnerable = false) {
    if (isVulnerable) {
      return null;
    }
    if (typeof ecosystem !== "string" || typeof packageName !== "string" || typeof version !== "string") {
      return null;
    }
    const eco = RECIPE_ECOSYSTEM_ALIASES[ecosystem.trim().toLowerCase()];
    if (!eco) return null;

    if (!packageName || packageName !== packageName.trim() || RECIPE_FORBIDDEN_RE.test(packageName) || packageName.includes("..") || packageName.includes("//") || packageName.startsWith("-")) {
      return null;
    }
    if (!version || version !== version.trim() || RECIPE_FORBIDDEN_RE.test(version) || version.includes("..") || RECIPE_FLOATING_VERSIONS.has(version.toLowerCase()) || RECIPE_WILDCARD_RE.test(version)) {
      return null;
    }

    const ecoPkgValid = (
      (eco === "npm" && packageName.length <= 214 && /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/.test(packageName)) ||
      (eco === "pypi" && packageName.length <= 128 && /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/.test(packageName)) ||
      (eco === "cargo" && packageName.length <= 64 && /^[A-Za-z][A-Za-z0-9_-]*$/.test(packageName)) ||
      (eco === "go" && packageName.length <= 256 && /^[A-Za-z0-9][A-Za-z0-9._-]*(?:\/[A-Za-z0-9][A-Za-z0-9._-]*)*$/.test(packageName)) ||
      (eco === "maven" && packageName.length <= 256 && /^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$/.test(packageName)) ||
      (eco === "docker" && packageName.length <= 255 && !packageName.includes(":") && !packageName.includes("@") && !packageName.endsWith("/") && /^[a-z0-9][a-z0-9._/-]*$/.test(packageName))
    );
    if (!ecoPkgValid) return null;

    const ecoVerValid = (
      (eco === "docker" && (/^sha256:[0-9a-f]{64}$/.test(version) || (/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(version) && !RECIPE_DOCKER_FLOATING_TAG_RE.test(version)))) ||
      (eco === "go" && /^v?[0-9][A-Za-z0-9._+-]{0,63}$/.test(version)) ||
      (eco !== "docker" && eco !== "go" && /^[0-9][A-Za-z0-9._+-]{0,63}$/.test(version))
    );
    if (!ecoVerValid) return null;

    const envMap = {};
    const validEnvKeys = Array.from(new Set(
      (Array.isArray(envVars) ? envVars : [])
        .filter((k) => typeof k === "string" && /^[A-Z][A-Z0-9_]{0,63}$/.test(k))
    )).sort();
    for (const k of validEnvKeys) {
      envMap[k] = `<YOUR_${k}>`;
    }

    const serverName = packageName
      .replace(/^@/, "")
      .toLowerCase()
      .replace(/[^a-z0-9._-]+/g, "-")
      .replace(/-{2,}/g, "-")
      .replace(/^[.\-_]+|[.\-_]+$/g, "")
      .slice(0, 64) || "mcp-server";

    let cliCommand = "";
    const alternateCommands = {};
    let cmd = "";
    let args = [];

    if (eco === "npm") {
      const spec = `${packageName}@${version}`;
      cliCommand = recipeFormatShell(["npx", "-y", spec]);
      alternateCommands.npm = recipeFormatShell(["npm", "install", "-g", spec]);
      cmd = "npx";
      args = ["-y", spec];
    } else if (eco === "pypi") {
      const spec = `${packageName}==${version}`;
      cliCommand = recipeFormatShell(["uvx", spec]);
      alternateCommands.pipx = recipeFormatShell(["pipx", "run", spec]);
      alternateCommands.pip = recipeFormatShell(["pip", "install", spec]);
      cmd = "uvx";
      args = [spec];
    } else if (eco === "cargo") {
      cliCommand = recipeFormatShell(["cargo", "install", packageName, "--version", version, "--locked"]);
      cmd = packageName;
      args = [];
    } else if (eco === "go") {
      const goVer = version.startsWith("v") ? version : `v${version}`;
      const spec = `${packageName}@${goVer}`;
      cliCommand = recipeFormatShell(["go", "install", spec]);
      const goParts = packageName.split("/");
      cmd = goParts.length >= 2 && RECIPE_GO_MAJOR_SUFFIX_RE.test(goParts[goParts.length - 1])
        ? goParts[goParts.length - 2]
        : goParts[goParts.length - 1];
      args = [];
    } else if (eco === "maven") {
      const coord = `${packageName}:${version}`;
      cliCommand = recipeFormatShell(["mvn", "dependency:get", `-Dartifact=${coord}`]);
      alternateCommands.jbang = recipeFormatShell(["jbang", coord]);
      cmd = "jbang";
      args = [coord];
    } else if (eco === "docker") {
      const imageRef = version.startsWith("sha256:") ? `${packageName}@${version}` : `${packageName}:${version}`;
      const envFlags = [];
      for (const k of validEnvKeys) {
        envFlags.push("-e", k);
      }
      args = ["run", "-i", "--rm", ...envFlags, imageRef];
      cliCommand = recipeFormatShell(["docker", ...args]);
      alternateCommands.docker_pull = recipeFormatShell(["docker", "pull", imageRef]);
      cmd = "docker";
    }

    const baseEntry = { command: cmd, args };
    const vscodeEntry = { type: "stdio", command: cmd, args };
    if (validEnvKeys.length > 0) {
      baseEntry.env = envMap;
      vscodeEntry.env = envMap;
    }

    return {
      ecosystem: eco,
      packageName,
      version,
      serverName,
      cliCommand,
      alternateCommands,
      clientSnippets: {
        claude_desktop: JSON.stringify({ mcpServers: { [serverName]: baseEntry } }, null, 2),
        cursor: JSON.stringify({ mcpServers: { [serverName]: baseEntry } }, null, 2),
        vscode: JSON.stringify({ servers: { [serverName]: vscodeEntry } }, null, 2),
        "mcp.json": JSON.stringify({ mcpServers: { [serverName]: baseEntry } }, null, 2),
      },
    };
  }

  function renderInstallRecipesHtml(recipe) {
    const tabs = [
      { id: "cli", label: "CLI", content: recipe.cliCommand },
      { id: "claude_desktop", label: "Claude Desktop", content: recipe.clientSnippets.claude_desktop },
      { id: "cursor", label: "Cursor", content: recipe.clientSnippets.cursor },
      { id: "vscode", label: "VS Code", content: recipe.clientSnippets.vscode },
      { id: "mcp.json", label: "mcp.json", content: recipe.clientSnippets["mcp.json"] },
    ];
    const altEntries = Object.entries(recipe.alternateCommands || {});
    const altHtml = altEntries.length > 0
      ? `<div class="install-recipe-alts">${altEntries.map(([label, altCmd]) =>
          `<div class="install-recipe-alt-row"><span class="install-recipe-alt-label">${escapeHtml(label)}:</span><code>${escapeHtml(altCmd)}</code></div>`
        ).join("")}</div>`
      : "";

    return `
      <section class="install-recipes-box" aria-label="Pinned safe install recipes for ${escapeHtml(recipe.packageName)} version ${escapeHtml(recipe.version)}">
        <div class="install-recipes-header">
          <strong>📦 Pinned Safe Install Recipes</strong>
          <span class="install-recipes-pin-badge">${escapeHtml(recipe.ecosystem)} • pinned</span>
        </div>
        <div class="install-recipe-tabs" role="tablist" aria-label="Install recipe formats">
          ${tabs.map((tab, idx) => `
            <button
              type="button"
              role="tab"
              class="install-recipe-tab${idx === 0 ? " active" : ""}"
              id="recipe-tab-${escapeHtml(tab.id)}"
              aria-selected="${idx === 0 ? "true" : "false"}"
              aria-controls="recipe-panel-${escapeHtml(tab.id)}"
              tabindex="${idx === 0 ? "0" : "-1"}"
              data-recipe-tab="${escapeHtml(tab.id)}"
            >${escapeHtml(tab.label)}</button>
          `).join("")}
        </div>
        ${tabs.map((tab, idx) => `
          <div
            role="tabpanel"
            id="recipe-panel-${escapeHtml(tab.id)}"
            aria-labelledby="recipe-tab-${escapeHtml(tab.id)}"
            class="install-recipe-panel${idx === 0 ? " active" : ""}"
            ${idx === 0 ? "" : "hidden"}
          >
            <div class="install-recipe-code-wrap">
              <pre class="install-recipe-code"><code>${escapeHtml(tab.content)}</code></pre>
              <button
                type="button"
                class="btn-copy-cmd btn-copy-recipe"
                aria-label="Copy ${escapeHtml(tab.label)} install recipe"
              >Copy</button>
            </div>
            ${tab.id === "cli" ? altHtml : ""}
          </div>
        `).join("")}
        <span class="sr-only install-recipe-live" aria-live="polite"></span>
      </section>
    `;
  }

  function bindInstallRecipeEvents(container) {
    const box = container.querySelector(".install-recipes-box");
    if (!box) return;
    const tabs = Array.from(box.querySelectorAll(".install-recipe-tab"));
    const panels = Array.from(box.querySelectorAll(".install-recipe-panel"));
    const liveRegion = box.querySelector(".install-recipe-live");

    function activateTab(targetTab) {
      const targetId = targetTab.dataset.recipeTab;
      tabs.forEach((t) => {
        const isActive = t === targetTab;
        t.classList.toggle("active", isActive);
        t.setAttribute("aria-selected", isActive ? "true" : "false");
        t.setAttribute("tabindex", isActive ? "0" : "-1");
      });
      panels.forEach((p) => {
        const matches = p.id === `recipe-panel-${targetId}`;
        p.classList.toggle("active", matches);
        p.hidden = !matches;
      });
    }

    tabs.forEach((tab, idx) => {
      tab.addEventListener("click", () => activateTab(tab));
      tab.addEventListener("keydown", (e) => {
        if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
          e.preventDefault();
          const dir = e.key === "ArrowRight" ? 1 : -1;
          const next = tabs[(idx + dir + tabs.length) % tabs.length];
          activateTab(next);
          next.focus();
        }
      });
    });

    box.querySelectorAll(".btn-copy-recipe").forEach((btn) => {
      btn.addEventListener("click", () => {
        const panel = btn.closest(".install-recipe-panel");
        const codeEl = panel && panel.querySelector(".install-recipe-code code");
        if (!codeEl) return;
        const text = codeEl.textContent || "";
        const origText = btn.textContent;
        const onSuccess = () => {
          btn.textContent = "Copied!";
          btn.classList.add("copied");
          if (liveRegion) liveRegion.textContent = "Install recipe copied to clipboard.";
          setTimeout(() => {
            btn.textContent = origText;
            btn.classList.remove("copied");
            if (liveRegion) liveRegion.textContent = "";
          }, 2000);
        };
        const onFailure = () => {
          btn.textContent = "Copy failed";
          if (liveRegion) liveRegion.textContent = "Failed to copy install recipe to clipboard.";
          setTimeout(() => {
            btn.textContent = origText;
            if (liveRegion) liveRegion.textContent = "";
          }, 2000);
        };
        copyTextToClipboard(text, onSuccess, onFailure);
      });
    });
  }

  function resolveAdvisorySourceUrls(advisoryId, aliases = []) {
    const allIds = [advisoryId, ...(aliases || [])];
    const urls = {};
    urls.osv = `https://osv.dev/vulnerability/${advisoryId}`;
    let cveId = null;
    let ghsaId = null;
    for (const aid of allIds) {
      if (aid.startsWith("CVE-") && !cveId) cveId = aid;
      else if (aid.startsWith("GHSA-") && !ghsaId) ghsaId = aid;
    }
    if (cveId) {
      urls.cve = `https://www.cve.org/CVERecord?id=${cveId}`;
      urls.nvd = `https://nvd.nist.gov/vuln/detail/${cveId}`;
    }
    if (ghsaId) urls.ghsa = `https://github.com/advisories/${ghsaId}`;
    return urls;
  }


window.toggleBasket = function(packageName) {
  if (selectedServers.has(packageName)) {
    selectedServers.delete(packageName);
  } else {
    selectedServers.add(packageName);
  }
  
  // Update button visual states
  document.querySelectorAll(`.btn-add-basket`).forEach(btn => {
    // Check if the data-pkg attribute matches the package name to identify the correct buttons
    if (btn.dataset.pkg === packageName) {
      if (selectedServers.has(packageName)) {
        btn.classList.add('active');
        btn.textContent = '✓ In Basket';
      } else {
        btn.classList.remove('active');
        btn.textContent = '+ Add to Basket';
      }
    }
  });

  // Update drawer count and visibility
  const drawer = document.getElementById('config-basket-drawer');
  const countSpan = document.getElementById('basket-count');
  
  if (drawer && countSpan) {
    countSpan.textContent = selectedServers.size;
    if (selectedServers.size > 0) {
      drawer.style.display = 'block';
    } else {
      drawer.style.display = 'none';
    }
  }

  // Trigger collision detection
  if (typeof window.detectCollisions === 'function') {
    window.detectCollisions();
  }

  // Update active client tab preview textarea
  const activeTab = document.querySelector('.basket-client-tab.active');
  if (activeTab) {
    const client = activeTab.dataset.client;
    const outputArea = document.getElementById('basketConfigOutput');
    if (outputArea && typeof window.generateMultiClientConfig === 'function') {
      outputArea.value = window.generateMultiClientConfig(client);
    }
  }
};

window.generateMultiClientConfig = function(clientType) {
  if (selectedServers.size === 0) return "";
  
  let configObj = {};
  if (["claude", "cursor", "windsurf", "cline"].includes(clientType)) {
    configObj = { mcpServers: {} };
  } else if (clientType === "zed") {
    configObj = { context_servers: {} };
  } else if (clientType === "continue") {
    configObj = { mcpServers: [] };
  }
  
  Array.from(selectedServers).forEach(pkg => {
    const s = catalogIndex.find(x => x.package_name === pkg);
    if (!s) return;
    
    const serverName = s.package_name.replace(/[^a-zA-Z0-9_-]/g, "_").replace(/^_+|_+$/g, "");
    const command = s.transport === "sse" ? "" : (s.ecosystem === "npm" ? "npx" : (s.ecosystem === "python" ? "uvx" : "mcp-server"));
    const args = s.transport === "sse" ? [] : ["-y", s.package_name];
    const env = s.required_env_vars ? Object.fromEntries(s.required_env_vars.map(e => [e, `<YOUR_${e}>`])) : {};
    
    if (["claude", "cursor", "windsurf", "cline"].includes(clientType)) {
      configObj.mcpServers[serverName] = { command, args, env };
    } else if (clientType === "zed") {
      configObj.context_servers[serverName] = { command, args, env };
    } else if (clientType === "continue") {
      configObj.mcpServers.push({ name: serverName, command, args, env });
    }
  });
  
  return JSON.stringify(configObj, null, 2);
};

window.detectCollisions = function() {
    const banner = document.getElementById("collisionWarning");
    if (!banner) return;
    
    // Build a map of tool names to the servers that provide them
    const toolMap = {};
    
    Array.from(selectedServers).forEach(pkgName => {
      const server = catalogIndex.find(s => s.package_name === pkgName);
      if (server && server.tools_sample) {
        server.tools_sample.forEach(tool => {
          if (!toolMap[tool]) {
            toolMap[tool] = [];
          }
          toolMap[tool].push(pkgName);
        });
      }
    });
    
    // Filter to find tools provided by more than one server
    const collisions = Object.entries(toolMap).filter(([tool, servers]) => servers.length > 1);
    
    if (collisions.length > 0) {
      let html = `<strong>⚠️ Cross-Server Tool Collision Detected</strong><br>The following tools are exported by multiple selected servers, which may cause runtime conflicts:<ul>`;
      collisions.forEach(([tool, servers]) => {
        html += `<li><code>${escapeHtml(tool)}</code> (in ${servers.map(escapeHtml).join(', ')})</li>`;
      });
      html += `</ul>`;
      
      banner.innerHTML = html;
      banner.style.display = "block";
    } else {
      banner.style.display = "none";
    }
  };


  // Multi-Client config generation
  window.generateMultiClientConfig = function(clientType) {
    if (selectedServers.size === 0) return "";
    
    let configObj = {};
    if (clientType === "claude" || clientType === "cursor" || clientType === "windsurf" || clientType === "cline") {
      configObj = { mcpServers: {} };
    } else if (clientType === "zed") {
      configObj = { context_servers: {} };
    } else if (clientType === "continue") {
      configObj = { mcpServers: [] };
    }
    
    Array.from(selectedServers).forEach(pkg => {
      const s = catalogIndex.find(x => x.package_name === pkg);
      if (!s) return;
      
      const serverName = s.package_name.replace(/[^a-zA-Z0-9_-]/g, "_").replace(/^_+|_+$/g, "");
      const command = s.transport === "sse" ? "" : (s.ecosystem === "npm" ? "npx" : (s.ecosystem === "python" ? "uvx" : "mcp-server"));
      const args = s.transport === "sse" ? [] : ["-y", s.package_name];
      const env = s.required_env_vars ? Object.fromEntries(s.required_env_vars.map(e => [e, `<YOUR_${e}>`])) : {};
      
      if (clientType === "claude" || clientType === "cursor" || clientType === "windsurf" || clientType === "cline") {
        configObj.mcpServers[serverName] = { command, args, env };
      } else if (clientType === "zed") {
        configObj.context_servers[serverName] = { command, args, env };
      } else if (clientType === "continue") {
        configObj.mcpServers.push({ name: serverName, command, args, env });
      }
    });
    
    return JSON.stringify(configObj, null, 2);
  };

  document.addEventListener("DOMContentLoaded", () => {
    checkBridgeConnection();

    // Bind click listeners for #btn-live-scan and #btn-live-drift
    const btnLiveScan = document.getElementById("btn-live-scan");
    if (btnLiveScan) {
        btnLiveScan.addEventListener("click", runLiveScan);
    }
    const btnLiveDrift = document.getElementById("btn-live-drift");
    if (btnLiveDrift) {
        btnLiveDrift.addEventListener("click", () => {
            alert("Baseline drift check not fully implemented yet.");
        });
    }

    document.querySelectorAll(".basket-client-tab").forEach(tab => {
      tab.addEventListener("click", () => {
        document.querySelectorAll(".basket-client-tab").forEach(t => t.classList.remove("active"));
        tab.classList.add("active");
        const client = tab.dataset.client;
        document.getElementById("basketConfigOutput").value = window.generateMultiClientConfig(client);
      });
    });
    
    document.getElementById("clearBasketBtn")?.addEventListener("click", () => {
      selectedServers.clear();
      
      document.querySelectorAll('.btn-add-basket').forEach(btn => {
        btn.classList.remove('active');
        btn.textContent = '+ Add to Basket';
      });
      
      document.getElementById('basket-count').textContent = '0';
      document.getElementById('config-basket-drawer').style.display = 'none';
      
      if (typeof window.detectCollisions === 'function') {
        window.detectCollisions();
      }
    });
    
    document.getElementById("closeBasketBtn")?.addEventListener("click", () => {
      document.getElementById('config-basket-drawer').style.display = 'none';
    });

    document.getElementById("copyBasketConfig")?.addEventListener("click", (e) => {
      const text = document.getElementById("basketConfigOutput").value;
      const btn = e.target;
      const originalText = btn.textContent;
      
      navigator.clipboard.writeText(text).then(() => {
        btn.textContent = "📋 Copied!";
        setTimeout(() => {
          btn.textContent = originalText;
        }, 2000);
      });
    });
  });


  window.compareVersions = function() {
    const verA = document.getElementById("diff-version-a")?.value;
    const verB = document.getElementById("diff-version-b")?.value;
    const diffResult = document.getElementById("diff-result");
    
    if (!verA || !verB || !currentInspectedServer || !diffResult) return;
    
    const sA = currentInspectedServer.versions.find(v => v.version === verA);
    const sB = currentInspectedServer.versions.find(v => v.version === verB);
    
    if (!sA || !sB) return;
    
    const toolsA = sA.tools || [];
    const toolsB = sB.tools || [];
    const toolsA_names = toolsA.map(t => t.name);
    const toolsB_names = toolsB.map(t => t.name);
    
    const added = toolsB_names.filter(t => !toolsA_names.includes(t));
    const removed = toolsA_names.filter(t => !toolsB_names.includes(t));
    
    let html = `<h4>Diff: v${escapeHtml(verA)} → v${escapeHtml(verB)}</h4>`;
    
    if (added.length === 0 && removed.length === 0) {
      html += `<p>No tool changes detected.</p>`;
    } else {
      if (added.length > 0) {
        html += `<div style="color: green; margin-bottom: 0.5rem;"><strong>Newly Added Tools:</strong><ul>${added.map(t => `<li>+ ${escapeHtml(t)}</li>`).join("")}</ul></div>`;
      }
      if (removed.length > 0) {
        html += `<div style="color: red; margin-bottom: 0.5rem;"><strong>Removed Tools:</strong><ul>${removed.map(t => `<li>- ${escapeHtml(t)}</li>`).join("")}</ul></div>`;
      }
    }
    
    // Security Deltas (CVEs)
    const advA = sA.advisories || [];
    const advB = sB.advisories || [];
    const cvesA = advA.map(a => a.id);
    const cvesB = advB.map(a => a.id);
    
    const cvesIntroduced = cvesB.filter(c => !cvesA.includes(c));
    const cvesResolved = cvesA.filter(c => !cvesB.includes(c));
    
    if (cvesIntroduced.length > 0) {
      html += `<div style="color: #d9534f; margin-bottom: 0.5rem;"><strong>🚨 New CVEs Introduced:</strong><ul>${cvesIntroduced.map(c => `<li>${escapeHtml(c)}</li>`).join("")}</ul></div>`;
    }
    if (cvesResolved.length > 0) {
      html += `<div style="color: #5cb85c; margin-bottom: 0.5rem;"><strong>✅ CVEs Resolved:</strong><ul>${cvesResolved.map(c => `<li>${escapeHtml(c)}</li>`).join("")}</ul></div>`;
    }
    
    diffResult.innerHTML = html;
  };


  // Offline Toast
  window.addEventListener('online', updateOnlineStatus);
  window.addEventListener('offline', updateOnlineStatus);

  function updateOnlineStatus() {
    let offlineBanner = document.getElementById("offline-banner");
    if (!navigator.onLine) {
      if (!offlineBanner) {
        offlineBanner = document.createElement("div");
        offlineBanner.id = "offline-banner";
        offlineBanner.style.cssText = "position: fixed; bottom: 10px; right: 10px; background: #d9534f; color: white; padding: 10px 20px; border-radius: 4px; z-index: 9999; box-shadow: 0 2px 8px rgba(0,0,0,0.2);";
        offlineBanner.innerHTML = "You are currently offline. Viewing cached data.";
        document.body.appendChild(offlineBanner);
      }
      offlineBanner.style.display = "block";
    } else {
      if (offlineBanner) {
        offlineBanner.style.display = "none";
      }
    }
  }

  // Check initial state
  if (!navigator.onLine) {
    updateOnlineStatus();
  }

  // Initialize
  init();
}


)();

  

if ("serviceWorker" in navigator && (window.location.protocol === "https:" || window.location.hostname === "localhost")) {
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("./sw.js").then((reg) => {
      console.debug("[SW] Registered with scope:", reg.scope);
    }).catch((err) => {
      console.warn("[SW] Registration failed:", err);
    });
  });
}


// ---------------------------------------------------------
// Live Bridge Handlers
// ---------------------------------------------------------

let bridgeToken = null;

async function checkBridgeConnection() {
  try {
    const res = await fetch("http://127.0.0.1:8765/health");
    if (!res.ok) throw new Error("Bridge not healthy");
    const data = await res.json();
    const statusPill = document.getElementById("bridge-status-pill");
    if (statusPill) {
        statusPill.className = "status-pill connected";
        statusPill.textContent = `🟢 Local Bridge Connected (v${data.version || '1.22.0'})`;
    }
    const infoText = document.getElementById("bridge-info-text");
    if (infoText) infoText.style.display = "none";
    const actions = document.getElementById("bridge-actions");
    if (actions) actions.style.display = "flex";
    
    // Auth handshake
    const authRes = await fetch("http://127.0.0.1:8765/api/v1/auth/challenge");
    if (authRes.ok) {
        const authData = await authRes.json();
        bridgeToken = authData.token;
    }
  } catch (err) {
    const statusPill = document.getElementById("bridge-status-pill");
    if (statusPill) {
        statusPill.className = "status-pill disconnected";
        statusPill.textContent = "⚪ Bridge Disconnected";
    }
    const infoText = document.getElementById("bridge-info-text");
    if (infoText) infoText.style.display = "inline";
    const actions = document.getElementById("bridge-actions");
    if (actions) actions.style.display = "none";
  }
}

async function runLiveScan() {
  try {
    const btn = document.getElementById("btn-live-scan");
    const origText = btn.innerHTML;
    btn.innerHTML = "⏳ Scanning...";
    btn.disabled = true;

    const resultsContainer = document.getElementById("bridge-results-container");
    const progressBar = document.getElementById("bridge-progress-bar");
    if (progressBar) {
        progressBar.style.display = "block";
        const fill = progressBar.querySelector(".progress-fill");
        const label = progressBar.querySelector(".progress-label");
        if (fill) fill.style.width = "0%";
        if (label) label.textContent = "Connecting...";
    }

    let scanCompleteData = null;

    if (window.EventSource) {
        await new Promise((resolve, reject) => {
            const es = new EventSource("http://127.0.0.1:8765/api/v1/events");
            
            es.addEventListener("scan_progress", (e) => {
                const data = JSON.parse(e.data);
                if (progressBar) {
                    const fill = progressBar.querySelector(".progress-fill");
                    const label = progressBar.querySelector(".progress-label");
                    if (fill) fill.style.width = `${data.percent}%`;
                    if (label) label.textContent = data.message || data.step;
                }
            });

            es.addEventListener("scan_complete", (e) => {
                scanCompleteData = JSON.parse(e.data);
                es.close();
                resolve();
            });

            es.onerror = (e) => {
                es.close();
                // We'll let the fallback handle it if no complete data
                if (!scanCompleteData) {
                    resolve(); // gracefully resolve to fallback
                }
            };
        });
    }

    let data;
    if (scanCompleteData) {
        // Fetch full results if scan_complete event doesn't have all data, or just use what it has
        // According to the daemon stream it just sends servers_found, vulnerabilities
        // We need to fetch the actual scan results to render them.
        const res = await fetch("http://127.0.0.1:8765/api/v1/scan");
        if (!res.ok) throw new Error("Scan failed");
        data = await res.json();
    } else {
        // Fallback without SSE
        const res = await fetch("http://127.0.0.1:8765/api/v1/scan");
        if (!res.ok) throw new Error("Scan failed");
        data = await res.json();
    }
    
    if (progressBar) {
        progressBar.style.display = "none";
    }
    let html = `<h3>Found ${data.servers.length} Servers</h3><ul class="audit-list">`;
    
    const escapeHtml = (str) => {
        if (str === null || str === undefined) return "";
        return String(str)
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#039;");
    };

    for (const server of data.servers) {
        // Find matching advisory if any
        let matchedAdvisory = null;
        for (const cve of allAdvisories) {
            if (cve.affected && cve.affected.some(a => a.package.name === server.package_name)) {
                // simple check
                matchedAdvisory = cve;
                break;
            }
        }
        
        if (matchedAdvisory) {
            html += `<li class="vuln-server">
                <strong>${escapeHtml(server.server_name)}</strong> (${escapeHtml(server.package_name)})
                <span class="badge risk-high">VULNERABLE</span>
                <button type="button" class="btn-sm btn-primary btn-autofix-server" data-client="${escapeHtml(server.client_name)}" data-server-name="${escapeHtml(server.server_name)}" data-target-version="latest">🛠️ Auto-Fix in Client</button>
            </li>`;
        } else {
            html += `<li class="safe-server">
                <strong>${escapeHtml(server.server_name)}</strong> (${escapeHtml(server.package_name)})
                <span class="badge risk-low">SAFE</span>
            </li>`;
        }
    }
    html += "</ul>";
    resultsContainer.innerHTML = html;

    if (!resultsContainer.dataset.autofixBound) {
        resultsContainer.dataset.autofixBound = "1";
        resultsContainer.addEventListener("click", (e) => {
            const btnEl = e.target.closest(".btn-autofix-server");
            if (!btnEl) return;
            window.autoFixServer(
                btnEl.dataset.client || "",
                btnEl.dataset.serverName || "",
                btnEl.dataset.targetVersion || "latest"
            );
        });
    }
    
    btn.innerHTML = origText;
    btn.disabled = false;
  } catch (err) {
    console.error(err);
    alert("Live scan failed. Is bridge running?");
  }
}

async function checkLiveDrift() {
    try {
        const res = await fetch("http://127.0.0.1:8765/api/v1/drift");
        if (!res.ok) throw new Error("Drift fetch failed");
        const data = await res.json();
        
        const resultsContainer = document.getElementById("bridge-results-container");
        let html = `<h3>Baseline Drift</h3>`;
        html += `<p>New Vulnerabilities: ${data.new_vulnerabilities.length}</p>`;
        html += `<p>Resolved Vulnerabilities: ${data.resolved_vulnerabilities.length}</p>`;
        html += `<p>Shadow Servers: ${data.shadow_servers.length}</p>`;
        
        resultsContainer.innerHTML = html;
    } catch (err) {
        console.error(err);
        alert("Drift check failed.");
    }
}

window.autoFixServer = async function(client, serverName, targetVersion) {
    if (!bridgeToken) {
        alert("Not authenticated with bridge.");
        return;
    }
    
    try {
        const res = await fetch("http://127.0.0.1:8765/api/v1/fix", {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "X-MCP-Bridge-Token": bridgeToken
            },
            body: JSON.stringify({
                client: client,
                server_name: serverName,
                target_version: targetVersion
            })
        });
        
        if (!res.ok) throw new Error("Fix failed");
        const data = await res.json();
        alert(data.message || "Successfully auto-fixed!");
        runLiveScan(); // refresh
    } catch (err) {
        console.error(err);
        alert("Auto-fix failed.");
    }
};
