/* ═══════════════════════════════════════════════════════════
   Controlled Execution Sandbox — Dashboard JavaScript
   Real-time execution, pipeline visualization, and log viewer
   ═══════════════════════════════════════════════════════════ */

// ─── State ──────────────────────────────────────────────────
let isExecuting = false;

// ─── Initialization ─────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
    refreshStats();
    refreshPolicy();
    refreshLogs();

    document.getElementById('btn-execute').addEventListener('click', executeCode);
    document.getElementById('btn-refresh-stats').addEventListener('click', refreshStats);
    document.getElementById('btn-refresh-logs').addEventListener('click', refreshLogs);

    // Character counter
    const codeInput = document.getElementById('code-input');
    const charCount = document.getElementById('char-count');
    codeInput.addEventListener('input', () => {
        charCount.textContent = `${codeInput.value.length} chars`;
    });

    // Ctrl+Enter to execute
    codeInput.addEventListener('keydown', (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
            e.preventDefault();
            executeCode();
        }
    });

    // Auto-refresh stats every 5s
    setInterval(refreshStats, 5000);
});

// ─── Execute Code ───────────────────────────────────────────
async function executeCode() {
    if (isExecuting) return;

    const input = document.getElementById('code-input').value.trim();
    if (!input) return;

    isExecuting = true;
    const btn = document.getElementById('btn-execute');
    const btnText = btn.querySelector('.btn-text');
    const btnLoading = btn.querySelector('.btn-loading');
    btnText.style.display = 'none';
    btnLoading.style.display = 'inline';
    btn.disabled = true;

    // Reset pipeline
    resetPipeline();

    // Animate through pipeline stages
    animatePipeline(1, 'active');

    try {
        const response = await fetch('/api/execute', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ input }),
        });

        const result = await response.json();
        if (!response.ok) {
            // Nothing was run, for example because too many runs are waiting.
            resetPipeline();
            displayResult({ allowed: true, success: false, error: result.error });
            return;
        }
        displayResult(result);
        animatePipelineResult(result);
        refreshStats();
        refreshLogs();

    } catch (err) {
        displayResult({
            success: false,
            allowed: false,
            error: `Network error: ${err.message}`,
            execution_time_ms: 0,
        });
    } finally {
        isExecuting = false;
        btnText.style.display = 'inline';
        btnLoading.style.display = 'none';
        btn.disabled = false;
    }
}

// ─── Display Result ─────────────────────────────────────────
function displayResult(result) {
    const container = document.getElementById('result-container');
    const badge = document.getElementById('result-badge');
    const time = document.getElementById('result-time');
    const body = document.getElementById('result-body');
    const details = document.getElementById('result-details');

    container.style.display = 'block';

    // Set header badge
    if (result.allowed && result.success) {
        badge.textContent = '✓ Executed';
        badge.className = 'result-badge success';
        container.style.borderColor = 'rgba(16, 185, 129, 0.3)';
    } else if (!result.allowed) {
        badge.textContent = '✗ Blocked';
        badge.className = 'result-badge blocked';
        container.style.borderColor = 'rgba(239, 68, 68, 0.3)';
    } else {
        badge.textContent = '⚠ Error';
        badge.className = 'result-badge error';
        container.style.borderColor = 'rgba(245, 158, 11, 0.3)';
    }

    time.textContent = `${result.execution_time_ms || 0}ms`;

    // Set body
    if (result.allowed && result.success) {
        body.textContent = result.output || '(no output)';
        body.className = 'result-body success-text';
    } else if (!result.allowed) {
        body.textContent = result.error || 'Input blocked by security policy';
        body.className = 'result-body blocked-text';
    } else {
        body.textContent = result.error || 'Execution failed';
        body.className = 'result-body error-text';
    }

    // Set details (violations + findings)
    const violations = result.violations || [];
    const findings = result.security_report?.findings || [];

    if (violations.length > 0 || findings.length > 0) {
        details.style.display = 'block';
        let html = '';

        if (violations.length > 0) {
            html += '<h4>🚫 Security Violations</h4>';
            violations.forEach(v => {
                html += `<div class="violation-item">
                    <span class="violation-icon">⛔</span>
                    <span>${escapeHtml(v)}</span>
                </div>`;
            });
        }

        if (findings.length > 0) {
            html += '<h4 style="margin-top: 0.6rem;">🔍 Static Analysis Findings</h4>';
            findings.forEach(f => {
                const sevClass = `severity-${f.severity.toLowerCase()}`;
                html += `<div class="finding-item">
                    <span class="finding-severity ${sevClass}">${f.severity}</span>
                    <span style="color: var(--text-secondary)">${escapeHtml(f.description)}</span>
                </div>`;
            });
        }

        details.innerHTML = html;
    } else {
        details.style.display = 'none';
    }

    // Scroll result into view
    container.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

// ─── Pipeline Animation ────────────────────────────────────
function resetPipeline() {
    for (let i = 1; i <= 6; i++) {
        const step = document.getElementById(`pipe-${i}`);
        step.className = 'pipeline-step';
        document.getElementById(`pipe-${i}-status`).textContent = '—';
    }
}

function animatePipeline(stepNum, state) {
    const step = document.getElementById(`pipe-${stepNum}`);
    const status = document.getElementById(`pipe-${stepNum}-status`);
    step.className = `pipeline-step ${state}`;

    const icons = { active: '⟳', passed: '✓', failed: '✗' };
    status.textContent = icons[state] || '—';
}

function animatePipelineResult(result) {
    const delay = 120;

    // Always passes parsing (Layer 1)
    setTimeout(() => animatePipeline(1, 'passed'), delay);

    if (!result.allowed) {
        // Find which layer blocked it
        const hasStaticFindings = result.security_report?.findings?.some(
            f => f.severity === 'BLOCKED' || f.severity === 'CRITICAL'
        );

        if (hasStaticFindings) {
            setTimeout(() => animatePipeline(2, 'failed'), delay * 2);
            setTimeout(() => animatePipeline(3, 'failed'), delay * 3);
        } else {
            setTimeout(() => animatePipeline(2, 'passed'), delay * 2);

            const hasPolicyBlock = result.policy_verdict && !result.policy_verdict.allowed;
            if (hasPolicyBlock) {
                setTimeout(() => animatePipeline(3, 'failed'), delay * 3);
            } else {
                setTimeout(() => animatePipeline(3, 'passed'), delay * 3);
                setTimeout(() => animatePipeline(4, 'failed'), delay * 4);
            }
        }
    } else {
        // All passed
        for (let i = 2; i <= 6; i++) {
            setTimeout(() => animatePipeline(i, 'passed'), delay * i);
        }

        // Check if resource limits were hit
        if (result.resource_usage?.was_killed) {
            setTimeout(() => animatePipeline(5, 'failed'), delay * 5);
        }
    }
}

// ─── Stats ──────────────────────────────────────────────────
async function refreshStats() {
    try {
        const response = await fetch('/api/stats');
        const stats = await response.json();

        const audit = stats.audit || {};
        document.getElementById('stat-total').textContent = audit.total_executions || 0;
        document.getElementById('stat-allowed').textContent = audit.total_allowed || 0;
        document.getElementById('stat-blocked').textContent = audit.total_blocked || 0;

        const total = audit.total_executions || 0;
        const blocked = audit.total_blocked || 0;
        const rate = total > 0 ? Math.round((blocked / total) * 100) : 0;
        document.getElementById('stat-block-rate').textContent = `${rate}%`;

    } catch (err) {
        console.error('Failed to refresh stats:', err);
    }
}

// ─── Policy ─────────────────────────────────────────────────
async function refreshPolicy() {
    try {
        const response = await fetch('/api/policy');
        const policy = await response.json();

        const grid = document.getElementById('policy-grid');
        const limits = policy.resource_limits || {};

        grid.innerHTML = `
            <div class="policy-item">
                <span class="policy-item-label">Allowed Modules</span>
                <span class="policy-item-value">${policy.python_allowed_modules || 0}</span>
            </div>
            <div class="policy-item">
                <span class="policy-item-label">Blocked Modules</span>
                <span class="policy-item-value">${policy.python_blocked_modules || 0}</span>
            </div>
            <div class="policy-item">
                <span class="policy-item-label">Allowed Cmds</span>
                <span class="policy-item-value">${policy.shell_allowed_commands || 0}</span>
            </div>
            <div class="policy-item">
                <span class="policy-item-label">Blocked Cmds</span>
                <span class="policy-item-value">${policy.shell_blocked_commands || 0}</span>
            </div>
            <div class="policy-item">
                <span class="policy-item-label">CPU Limit</span>
                <span class="policy-item-value">${limits.max_cpu_time_seconds || 5}s</span>
            </div>
            <div class="policy-item">
                <span class="policy-item-label">Memory</span>
                <span class="policy-item-value">${limits.max_memory_mb || 50}MB</span>
            </div>
            <div class="policy-item">
                <span class="policy-item-label">Patterns</span>
                <span class="policy-item-value">${policy.dangerous_patterns || 0}</span>
            </div>
            <div class="policy-item">
                <span class="policy-item-label">Max Output</span>
                <span class="policy-item-value">${formatBytes(limits.max_output_bytes || 10240)}</span>
            </div>
        `;
    } catch (err) {
        console.error('Failed to refresh policy:', err);
    }
}

// ─── Logs ───────────────────────────────────────────────────
async function refreshLogs() {
    try {
        const response = await fetch('/api/logs?limit=20&session=true');
        const data = await response.json();
        const entries = data.logs || [];

        const container = document.getElementById('log-entries');

        if (entries.length === 0) {
            container.innerHTML = '<div class="log-empty">No executions yet. Try running some code above.</div>';
            return;
        }

        container.innerHTML = entries.reverse().map(entry => {
            const ts = entry.timestamp ? entry.timestamp.substring(11, 19) : '';
            const verdict = entry.verdict || 'UNKNOWN';
            const verdictClass = verdict.toLowerCase();
            const duration = entry.duration_ms ? `${entry.duration_ms.toFixed(1)}ms` : '—';
            const input = entry.input_text || '';

            return `<div class="log-entry">
                <span class="log-time">${ts}</span>
                <span class="log-verdict ${verdictClass}">${verdict}</span>
                <span class="log-duration">${duration}</span>
                <span class="log-input" title="${escapeHtml(input)}">${escapeHtml(input.substring(0, 60))}</span>
            </div>`;
        }).join('');

    } catch (err) {
        console.error('Failed to refresh logs:', err);
    }
}

// ─── Utilities ──────────────────────────────────────────────
function escapeHtml(text) {
    // Quotes too, because the result is also used inside attributes.
    return String(text).replace(/[&<>"']/g, (character) => `&#${character.charCodeAt(0)};`);
}

function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes}B`;
    return `${(bytes / 1024).toFixed(0)}KB`;
}
