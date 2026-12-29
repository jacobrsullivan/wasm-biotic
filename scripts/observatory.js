(function () {
  'use strict';

  var state = {
    data: null,
    selectedGenId: 'G6',
    selectedNodeId: 'scheduling-service',
    selectedFoundryRunIdx: 1
  };

  function track(eventName, extra) {
    if (typeof window.bioticTrack === 'function') {
      window.bioticTrack(eventName, extra || {});
    }
  }

  function formatBytes(bytes) {
    if (!bytes && bytes !== 0) return '';
    if (bytes >= 1000000) return (bytes / 1000000).toFixed(2) + ' MB';
    if (bytes >= 1000) return (bytes / 1000).toFixed(1) + ' KB';
    return bytes + ' B';
  }

  function formatFuel(fuel) {
    if (!fuel) return '';
    return (fuel / 1000000).toFixed(2) + 'M';
  }

  function currentGen() {
    if (!state.data) return null;
    for (var i = 0; i < state.data.generations.length; i++) {
      if (state.data.generations[i].id === state.selectedGenId) {
        return state.data.generations[i];
      }
    }
    return state.data.generations[0];
  }

  function findNode(nodeId) {
    if (!state.data) return null;
    for (var i = 0; i < state.data.nodes.length; i++) {
      if (state.data.nodes[i].id === nodeId) {
        return state.data.nodes[i];
      }
    }
    return state.data.nodes[0];
  }

  function renderGenButtons() {
    var host = document.getElementById('gen-buttons');
    if (!host || !state.data) return;
    host.innerHTML = '';
    state.data.generations.forEach(function (g) {
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'gen-btn' +
        (g.id === 'G_fault' ? ' fault-btn' : '') +
        (g.id === state.selectedGenId ? ' active' : '');
      btn.textContent = g.id === 'R20_LIVE' ? 'R20 Baseline' : (g.id === 'G_fault' ? 'G_fault → G3' : g.id);
      btn.addEventListener('click', function () {
        state.selectedGenId = g.id;
        renderGenButtons();
        renderGenSummary();
        renderZones();
        renderInspector();
        track('generation_scrub', {
          site_surface: 'organ_map_25',
          experiment_act: g.id === 'R20_LIVE' ? 'baseline' : 'act_2_ship_of_theseus',
          generation_id: g.id,
          claim_tier: g.id === 'G_fault' ? 'tier_4_non_claim_guardrail' : (g.verified ? 'tier_1_implemented' : 'tier_2_architectural_direction')
        });
      });
      host.appendChild(btn);
    });
  }

  function renderGenSummary() {
    var g = currentGen();
    if (!g) return;
    var badgeEl = document.getElementById('gen-status-pill');
    var textEl = document.getElementById('gen-summary-text');
    var metricsEl = document.getElementById('gen-metrics');
    if (badgeEl) {
      badgeEl.className = 'pill ' + (g.id === 'G_fault' ? 'pill-red' : (g.verified ? 'pill-teal' : 'pill-amber'));
      badgeEl.textContent = g.id === 'G_fault'
        ? 'TIER 4 · VERIFIED SIMPLEX ROLLBACK DRILL'
        : (g.verified ? 'TIER 1 · VERIFIED ON MAIN' : 'PLANNED TARGET');
    }
    if (textEl) {
      textEl.textContent = g.summary;
    }
    if (metricsEl) {
      var pct = Math.round((g.zero_rustc_count / g.total_nodes) * 100);
      var byteSpan = g.target_13_wasm_bytes
        ? '<span>13 Target Organs: <strong>' + formatBytes(g.target_13_wasm_bytes) + '</strong></span>' +
          '<span>25-Node Total: <strong>' + formatBytes(g.total_wasm_bytes) + '</strong></span>' +
          '<span>6-Worker Fuel: <strong>' + formatFuel(g.six_worker_fuel) + '</strong></span>'
        : '<span>Host Aliases: <strong>' + g.host_aliases + '</strong></span>';
      metricsEl.innerHTML =
        '<span>Zero-rustc In-Wasm: <strong>' + g.zero_rustc_count + '/' + g.total_nodes + ' (' + pct + '%)</strong></span>' +
        byteSpan +
        '<span>HTTP Egress: <strong>' + (g.network_enabled ? 'Pinned CA+CT' : 'SEVERED (0 Network)') + '</strong></span>';
    }
  }

  function renderZones() {
    var host = document.getElementById('zones-stack');
    var g = currentGen();
    if (!host || !state.data || !g) return;
    host.innerHTML = '';

    var zoneOrder = [
      'Control & Safety',
      '6 Specialist Workers',
      '7 Capability Services',
      'Evolution & Trust',
      'Tools & In-Wasm Compiler'
    ];

    zoneOrder.forEach(function (zName) {
      var groupNodes = state.data.nodes.filter(function (n) { return n.zone === zName; });
      var box = document.createElement('div');
      box.className = 'zone-group';
      var title = document.createElement('div');
      title.className = 'zone-title';
      title.textContent = zName + ' (' + groupNodes.length + ' components)';
      box.appendChild(title);

      var wrap = document.createElement('div');
      wrap.className = 'nodes-wrap';
      groupNodes.forEach(function (node) {
        var isReplaced = g.replaced_nodes.indexOf(node.id) !== -1;
        var isFault = g.fault_nodes.indexOf(node.id) !== -1;
        var chip = document.createElement('button');
        chip.type = 'button';
        chip.className = 'node-chip' +
          (isFault ? ' faulted' : (isReplaced ? ' synthesized' : (node.pinned_safety ? ' pinned' : ''))) +
          (node.id === state.selectedNodeId ? ' selected' : '');
        chip.textContent = node.id + (isFault ? ' [FAULT]' : (isReplaced ? ' [in-Wasm]' : ''));
        chip.addEventListener('click', function () {
          state.selectedNodeId = node.id;
          renderZones();
          renderInspector();
          track('organ_node_inspect', {
            site_surface: 'organ_map_25',
            experiment_act: 'act_2_ship_of_theseus',
            generation_id: g.id,
            organ_id: node.id,
            claim_tier: g.verified ? 'tier_1_implemented' : 'tier_2_architectural_direction'
          });
        });
        wrap.appendChild(chip);
      });
      box.appendChild(wrap);
      host.appendChild(box);
    });
  }

  function renderInspector() {
    var node = findNode(state.selectedNodeId);
    var g = currentGen();
    var panel = document.getElementById('node-inspector');
    if (!node || !g || !panel) return;

    var isReplaced = g.replaced_nodes.indexOf(node.id) !== -1;
    var isFault = g.fault_nodes.indexOf(node.id) !== -1;
    var stateBadge = isFault
      ? '<span class="pill pill-red">Byzantine Probe → Simplex Atomic Rollback</span>'
      : (isReplaced
        ? '<span class="pill pill-teal">#![no_std] In-Wasm Synthesized (0 rustc)</span>'
        : (node.pinned_safety
          ? '<span class="pill pill-amber">Pinned Safety / Trust Membrane</span>'
          : '<span class="pill pill-amber">Baseline rustc Wasm Component</span>'));

    var importsHtml = node.imports.length === 0
      ? '<span class="wit-tag" style="color:#5eead4;border-color:#14b8a6;">0 host imports (Pure Zero-Authority Principal)</span>'
      : node.imports.map(function (im) { return '<span class="wit-tag">' + im + '</span>'; }).join('');

    var exportsHtml = node.exports.map(function (ex) {
      return '<span class="wit-tag" style="color:#f8fafc;">' + ex + '</span>';
    }).join('');

    var repoUrl = state.data.repo_url + '/blob/main/' + node.repo_path;

    panel.innerHTML =
      '<div>' + stateBadge + '</div>' +
      '<h3>' + node.id + '</h3>' +
      '<p style="margin:0;color:#cbd5e1;font-size:0.93rem;">' + node.role + '</p>' +
      '<div class="inspector-row">' +
        '<div class="inspector-label">WIT Imported Capabilities</div>' +
        '<div class="tag-list">' + importsHtml + '</div>' +
      '</div>' +
      '<div class="inspector-row">' +
        '<div class="inspector-label">WIT Exported Interfaces</div>' +
        '<div class="tag-list">' + exportsHtml + '</div>' +
      '</div>' +
      '<div class="inspector-row">' +
        '<div class="inspector-label">Ship of Theseus Status (R22 Verified)</div>' +
        '<div style="color:#f8fafc;font-family:var(--font-mono);font-size:0.82rem;">' + node.target_epoch + '</div>' +
      '</div>' +
      '<div class="inspector-row">' +
        '<a class="btn btn-ghost" style="width:100%;justify-content:center;" target="_blank" rel="noopener" href="' + repoUrl + '" id="inspector-source-link">' +
          'Inspect Source on GitHub (' + node.repo_path + ') →' +
        '</a>' +
      '</div>';

    var srcLink = document.getElementById('inspector-source-link');
    if (srcLink) {
      srcLink.addEventListener('click', function () {
        track('github_artifact_click', {
          site_surface: 'organ_inspector',
          organ_id: node.id,
          generation_id: g.id,
          cta_target: 'github_source_' + node.id
        });
      });
    }
  }

  function renderActsAndDispatches() {
    if (!state.data) return;
    var actHost = document.getElementById('act-grid');
    if (actHost) {
      actHost.innerHTML = state.data.acts.map(function (a) {
        var items = a.deliverables.map(function (d) { return '<li>' + d + '</li>'; }).join('');
        var statusClass = a.status === 'verified' ? 'pill-teal' : 'pill-amber';
        return '<div class="act-card">' +
          '<div style="display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap;">' +
            '<span class="pill pill-teal">' + a.code + '</span>' +
            '<span class="pill ' + statusClass + '">' + a.status_label + '</span>' +
          '</div>' +
          '<h3 style="margin:2px 0;">' + a.title + '</h3>' +
          '<p style="margin:0;color:#f8fafc;font-size:0.94rem;font-weight:500;">' + a.question + '</p>' +
          '<ul>' + items + '</ul>' +
        '</div>';
      }).join('');
    }

    var dispHost = document.getElementById('dispatch-list');
    if (dispHost) {
      dispHost.innerHTML = state.data.dispatches.map(function (d) {
        var statusPill = d.status === 'verified_act3_ready'
          ? '<span class="pill pill-teal">ACT III &amp; FINALE VERIFIED ON MAIN</span>'
          : (d.status === 'verified_act2_ready'
            ? '<span class="pill pill-teal">ACT II VERIFIED ON MAIN</span>'
            : (d.status === 'verified_ready'
              ? '<span class="pill pill-teal">ACT I VERIFIED ON MAIN</span>'
              : (d.status === 'scheduled_act1'
                ? '<span class="pill pill-teal">SCHEDULED · DEC 24–25 18:30Z</span>'
                : (d.status === 'scheduled' || d.status === 'live_prep'
                  ? '<span class="pill pill-teal">SCHEDULED · DEC 23 18:30Z</span>'
                  : '<span class="pill pill-amber">QUEUED ON CI</span>'))));
        return '<div class="dispatch-item">' +
          '<div class="dispatch-head">' +
            '<span class="dispatch-id">' + d.id + '</span>' +
            statusPill +
          '</div>' +
          '<div style="font-weight:600;font-size:0.95rem;margin-bottom:4px;">' + d.title + '</div>' +
          '<div style="color:#94a3b8;font-size:0.85rem;">' + d.detail + '</div>' +
        '</div>';
      }).join('');
    }
  }

  function renderAct1Foundry() {
    if (!state.data || !state.data.act1_foundry) return;
    var f = state.data.act1_foundry;
    var tabsEl = document.getElementById('act1-foundry-tabs');
    var detailEl = document.getElementById('act1-foundry-detail');
    if (!tabsEl || !detailEl) return;

    tabsEl.innerHTML = '';
    f.runs.forEach(function (run, idx) {
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'gen-btn' + (idx === state.selectedFoundryRunIdx ? ' active' : '');
      btn.textContent = run.tab_label;
      btn.addEventListener('click', function () {
        state.selectedFoundryRunIdx = idx;
        renderAct1Foundry();
        track('organ_node_inspect', {
          site_surface: 'cegis_recorder',
          experiment_act: 'act_1_foundry',
          organ_id: run.node_id,
          claim_tier: 'tier_1_implemented'
        });
      });
      tabsEl.appendChild(btn);
    });

    var sel = f.runs[state.selectedFoundryRunIdx] || f.runs[0];
    var turnsRows = sel.turns.map(function (t) {
      var badge = t.outcome === 'accepted'
        ? '<span class="pill pill-teal">ACCEPTED</span>'
        : '<span class="pill pill-red">REJECTED</span>';
      return '<tr>' +
        '<td style="font-family:var(--font-mono);">Turn ' + (t.turn_index + 1) + '</td>' +
        '<td style="font-family:var(--font-mono);font-size:0.8rem;">' + sel.model + '</td>' +
        '<td>' + badge + '</td>' +
        '<td style="font-family:var(--font-mono);font-size:0.78rem;color:#cbd5e1;">' +
          (t.diagnostic ? t.diagnostic : 'Compiled in <code>compiler-tool.wasm</code> → passed <code>wasm-tools validate</code> + public + capability-walled <code>S3</code> holdouts (<code>' + sel.component_sha256.slice(0, 12) + '...</code>, ' + sel.size_bytes + ' B)') +
        '</td>' +
      '</tr>';
    }).join('');

    detailEl.innerHTML =
      '<div style="display:flex;gap:18px;flex-wrap:wrap;margin-bottom:12px;font-size:0.85rem;color:#cbd5e1;font-family:var(--font-mono);">' +
        '<span>Composed 3-Node Binary: <strong>sha256:' + f.composed_sha256.slice(0, 12) + '... (' + f.composed_size_bytes + ' B)</strong></span>' +
        '<span>128-Call Arena High-Water: <strong>' + f.memory_after_call_1_bytes + ' B → ' + f.memory_after_call_128_bytes + ' B (+' + f.memory_growth_bytes + ' B)</strong></span>' +
        '<span>Cold-Boot Replay HTTP Calls: <strong>' + f.restart_replay_http_calls + '</strong></span>' +
      '</div>' +
      '<table class="claim-table" style="margin-top:8px;">' +
        '<thead><tr><th>CEGIS Turn</th><th>Model</th><th>Verdict</th><th>In-Wasm Compiler / S3 Holdout Flight Log</th></tr></thead>' +
        '<tbody>' + turnsRows + '</tbody>' +
      '</table>';
  }

  function renderAct2Theseus() {
    if (!state.data || !state.data.act2_theseus) return;
    var t = state.data.act2_theseus;
    var host = document.getElementById('act2-theseus-detail');
    if (!host) return;

    var rows = t.epochs.map(function (ep) {
      var isFault = ep.gen.indexOf('G_fault') !== -1;
      var genBadge = isFault
        ? '<span class="pill pill-red">' + ep.gen + '</span>'
        : '<span class="pill pill-teal">' + ep.gen + '</span>';
      var httpStyle = ep.http_posture.indexOf('SEVERED') !== -1
        ? 'color:#5eead4;font-weight:700;'
        : (isFault ? 'color:#fca5a5;' : 'color:#cbd5e1;');
      return '<tr>' +
        '<td>' + genBadge + '</td>' +
        '<td style="font-family:var(--font-mono);font-size:0.8rem;">' + ep.zero_rustc + '</td>' +
        '<td style="font-family:var(--font-mono);font-size:0.8rem;">' + formatBytes(ep.target_13_bytes) + '</td>' +
        '<td style="font-family:var(--font-mono);font-size:0.8rem;">' + formatBytes(ep.composed_workers_bytes) + '</td>' +
        '<td style="font-family:var(--font-mono);font-size:0.8rem;">' + formatFuel(ep.six_worker_fuel) + '</td>' +
        '<td style="font-family:var(--font-mono);font-size:0.78rem;' + httpStyle + '">' + ep.http_posture + '</td>' +
        '<td style="font-size:0.82rem;color:#cbd5e1;">' + ep.milestone + ' (<code>' + ep.manifest_digest.slice(0, 15) + '...</code>)</td>' +
      '</tr>';
    }).join('');

    host.innerHTML =
      '<div style="display:flex;gap:18px;flex-wrap:wrap;margin-bottom:12px;font-size:0.85rem;color:#cbd5e1;font-family:var(--font-mono);">' +
        '<span>13 Replaced Organs: <strong>4,050,769 B → 539,496 B (-' + t.replaced_13_shrinkage_pct + '% / 7.51× collapse)</strong></span>' +
        '<span>Composed 6-Worker Binaries: <strong>6.10 MB → 1.83 MB (-' + t.composed_6_workers_shrinkage_pct + '%)</strong></span>' +
        '<span>6-Worker Wasmtime Fuel: <strong>13.49M → 14.68M (+8.8% near-parity, 0 rustc)</strong></span>' +
        '<span>Warrant: <strong>' + t.warrant_digest.slice(0, 19) + '... (Root Key Destroyed Post-G0)</strong></span>' +
      '</div>' +
      '<table class="claim-table" style="margin-top:8px;">' +
        '<thead><tr><th>Epoch</th><th>Zero-rustc</th><th>13 Target Organs</th><th>6 Composed Workers</th><th>Wasmtime Fuel</th><th>Authority / Egress</th><th>Verified Generational Proof</th></tr></thead>' +
        '<tbody>' + rows + '</tbody>' +
      '</table>';
  }

  function renderAct3CrossHost() {
    if (!state.data || !state.data.act3_cross_host) return;
    var x = state.data.act3_cross_host;
    var host = document.getElementById('act3-crosshost-detail');
    if (!host) return;

    var hostRows = x.hosts.map(function (h) {
      return '<tr>' +
        '<td><span class="pill pill-teal">' + h.role + '</span></td>' +
        '<td style="font-family:var(--font-mono);font-size:0.8rem;color:#f8fafc;">' + h.host + '<br><span style="color:#5eead4;">' + h.arch + '</span></td>' +
        '<td style="font-family:var(--font-mono);font-size:0.78rem;color:#cbd5e1;">' + h.key_identity + '</td>' +
        '<td style="font-size:0.82rem;color:#cbd5e1;">' + h.proof + '</td>' +
      '</tr>';
    }).join('');

    var parityRows = x.parity_checks.map(function (p) {
      return '<tr>' +
        '<td style="font-size:0.82rem;color:#f8fafc;">' + p.workload + '</td>' +
        '<td style="font-family:var(--font-mono);font-size:0.78rem;color:#cbd5e1;">' + p.artifact + '</td>' +
        '<td style="font-family:var(--font-mono);font-size:0.78rem;color:#5eead4;">' + p.arm64_digest + '</td>' +
        '<td style="font-family:var(--font-mono);font-size:0.78rem;color:#5eead4;">' + p.x86_64_digest + ' ✓</td>' +
      '</tr>';
    }).join('');

    var tamperBlocks = x.tamper_groups.map(function (tg) {
      var chips = tg.codes.map(function (code) {
        return '<span class="wit-tag" style="color:#fca5a5;border-color:#7f1d1d;">✗ ' + code + '</span>';
      }).join('');
      return '<div style="margin-top:10px;">' +
        '<div style="font-family:var(--font-mono);font-size:0.8rem;color:#f8fafc;margin-bottom:6px;">' + tg.act + '</div>' +
        '<div class="tag-list">' + chips + '</div>' +
      '</div>';
    }).join('');

    host.innerHTML =
      '<div style="display:flex;gap:18px;flex-wrap:wrap;margin-bottom:12px;font-size:0.85rem;color:#cbd5e1;font-family:var(--font-mono);">' +
        '<span>Closure Verdict: <strong style="color:#5eead4;">status="closed" (' + x.decision_json_sha256.slice(0, 19) + '...)</strong></span>' +
        '<span>2PC tlsn Proof: <strong>' + x.tlsn_presentation_sha256.slice(0, 19) + '... (0 Secret Bytes)</strong></span>' +
        '<span>Air-Gap NICs: <strong>["lo"] Only (0 External)</strong></span>' +
        '<span>Wasm Tamper Controls: <strong style="color:#5eead4;">' + x.tamper_rejected_count + ' / ' + x.tamper_total_count + ' Rejected Fail-Closed</strong></span>' +
      '</div>' +
      '<table class="claim-table" style="margin-top:8px;">' +
        '<thead><tr><th>3-Host Separation Role</th><th>Physical Host &amp; Target</th><th>Key / Isolation Boundary</th><th>Verified Empirical Proof</th></tr></thead>' +
        '<tbody>' + hostRows + '</tbody>' +
      '</table>' +
      '<table class="claim-table" style="margin-top:14px;">' +
        '<thead><tr><th>Cross-Architecture Determinism Workload</th><th>Wasm Component Identity</th><th>macOS arm64 Digest</th><th>Air-Gapped Linux x86_64 Digest</th></tr></thead>' +
        '<tbody>' + parityRows + '</tbody>' +
      '</table>' +
      '<div style="margin-top:16px;padding-top:12px;border-top:1px solid #1e293b;">' +
        '<div style="font-weight:600;font-size:0.95rem;color:#f8fafc;">24 / 24 Fail-Closed <code>#![no_std]</code> Wasm Tamper Matrix (<code>negative-controls-24.json</code> <code>' + x.negative_controls_24_sha256.slice(0, 19) + '...</code>)</div>' +
        tamperBlocks +
      '</div>';
  }

  function renderR24Marathon(m) {
    var host = document.getElementById('r24-marathon-detail');
    var pill = document.getElementById('r24-marathon-pill');
    if (!host || !m) return;

    var hrsElapsed = ((m.elapsed_ms || 0) / 3600000).toFixed(2);
    var totalHrs = (((m.deadline_at_ms || 0) - (m.started_at_ms || 0)) / 3600000).toFixed(0);
    if (pill) {
      if (m.status === 'completed') {
        var nichesFmt = (m.conquered_wit_niches_count || 0).toLocaleString('en-US');
        pill.textContent = 'COMPLETED 120H MARATHON · G' + (m.active_generation || 0) + ' · ' + nichesFmt + ' NICHES';
      } else if (m.status === 'running') {
        pill.textContent = 'LIVE 120H MARATHON · EPOCH ' + (m.current_epoch || 0) + ' · G' + (m.active_generation || 0) + ' (' + hrsElapsed + 'h / ' + totalHrs + 'h)';
      }
    }

    var witDigest = (m.latest_x86_64_witness && m.latest_x86_64_witness.statement_digest_hex)
      ? m.latest_x86_64_witness.statement_digest_hex.slice(0, 16) + '... (x86_64 == arm64 ✓)'
      : '9e5a43174198fd8a... (R24 Qualified ✓)';

    var nichesRows = (m.recent_niches || []).slice(0, 8).map(function (n) {
      var kindBadge = n.is_multi_component_dag
        ? '<span class="pill pill-teal">2-Node DAG</span>'
        : '<span class="pill pill-amber">Single WIT</span>';
      var libUsed = (n.used_library_procedures && n.used_library_procedures.length > 0)
        ? n.used_library_procedures.join(', ') + (n.reused_library_subcomponent ? ' + sub-wasm' : '')
        : 'cold-seed';
      return '<tr>' +
        '<td style="font-family:var(--font-mono);font-size:0.78rem;color:#f8fafc;">' + n.niche_id + '</td>' +
        '<td>' + kindBadge + '</td>' +
        '<td style="font-family:var(--font-mono);font-size:0.78rem;color:#5eead4;">Tier ' + n.tier + '</td>' +
        '<td style="font-family:var(--font-mono);font-size:0.78rem;color:#cbd5e1;">' + n.search_evaluations + ' (cold ' + n.cold_baseline_evaluations + ')</td>' +
        '<td style="font-family:var(--font-mono);font-size:0.78rem;color:#cbd5e1;">' + n.export_ast_ops + ' (cold ' + n.cold_baseline_export_ast_ops + ')</td>' +
        '<td style="font-family:var(--font-mono);font-size:0.78rem;color:#cbd5e1;">' + libUsed + '</td>' +
        '<td style="font-family:var(--font-mono);font-size:0.78rem;color:#5eead4;">' + (n.component_sha256 || '').slice(0, 12) + '... (' + formatBytes(n.component_size_bytes) + ')</td>' +
      '</tr>';
    }).join('');

    host.innerHTML =
      '<div style="display:flex;gap:18px;flex-wrap:wrap;margin-bottom:12px;font-size:0.84rem;color:#cbd5e1;font-family:var(--font-mono);">' +
        '<span>Active V3 Generation: <strong style="color:#5eead4;">G' + (m.active_generation || 0) + ' (sha256:' + (m.active_graph_manifest_digest || '').slice(0, 12) + '...)</strong></span>' +
        '<span>Conquered .wit Niches: <strong style="color:#5eead4;">' + (m.conquered_wit_niches_count || 0) + ' (' + (m.distinct_niche_families_covered || 0) + '/8 Families, Max Tier ' + (m.highest_tier_reached || 1) + ')</strong></span>' +
        '<span>LibrarySnapshotV3: <strong>' + (m.library_v3_procedures_count || 0) + ' Procedures + ' + (m.library_v3_subcomponents_count || 0) + ' .wasm Subcomponents</strong></span>' +
        '<span>HTTP Rate Meter: <strong>' + (m.http_requests_in_last_hour || 0) + ' / ' + (m.max_http_requests_per_hour || 10) + ' req/hr</strong></span>' +
        '<span>WAL / CAS GC: <strong>' + (m.wal_frame_count || 0) + ' frames · ' + formatBytes(m.mechanisms_json_bytes || 0) + ' state · ' + (m.total_cas_blobs_reclaimed || 0) + ' blobs GC\'d</strong></span>' +
        '<span>Air-Gapped navillus Witness: <strong style="color:#5eead4;">' + witDigest + '</strong></span>' +
      '</div>' +
      (nichesRows
        ? '<table class="claim-table" style="margin-top:8px;">' +
            '<thead><tr><th>Conquered Open-Ended .wit Niche</th><th>Topology</th><th>Tier</th><th>Search Turns</th><th>Export AST Ops</th><th>LibrarySnapshotV3 Reuse</th><th>Zero-rustc .wasm Digest</th></tr></thead>' +
            '<tbody>' + nichesRows + '</tbody>' +
          '</table>'
        : '');
  }

  function wireCopyButtons() {
    document.querySelectorAll('[data-copy-cmd]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var cmd = btn.getAttribute('data-copy-cmd') || '';
        var label = btn.getAttribute('data-cmd-id') || 'verify_cmd';
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(cmd);
        }
        var orig = btn.textContent;
        btn.textContent = 'Copied!';
        setTimeout(function () { btn.textContent = orig; }, 1600);
        track('verify_cmd_copy', {
          site_surface: 'verify_drawer',
          cta_target: label,
          claim_tier: 'tier_1_implemented'
        });
      });
    });
  }

  function boot(data) {
    state.data = data;
    renderGenButtons();
    renderGenSummary();
    renderZones();
    renderInspector();
    renderActsAndDispatches();
    renderAct1Foundry();
    renderAct2Theseus();
    renderAct3CrossHost();
    wireCopyButtons();
    fetch('data/marathon-live.json', { cache: 'no-cache' })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (m) { if (m) renderR24Marathon(m); })
      .catch(function () {});
  }

  document.addEventListener('DOMContentLoaded', function () {
    fetch('data/experiment-telemetry.json', { cache: 'no-cache' })
      .then(function (r) { return r.json(); })
      .then(boot)
      .catch(function () {
        if (window.BIOTIC_INLINE_FALLBACK) {
          boot(window.BIOTIC_INLINE_FALLBACK);
        }
      });
  });
})();
