function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function animateWorkflow() {
    const nodes = document.querySelectorAll('#workflow-diagram .wf-node');
    if (!nodes.length) return;
    nodes.forEach(n => n.classList.remove('active'));
    nodes.forEach((node, idx) => {
        setTimeout(() => {
            node.classList.add('active');
        }, idx * 280);
    });
}

async function runSelfTests() {
    const btn = document.getElementById('run-tests-btn');
    const container = document.getElementById('self-test-results');
    if (!btn || !container) return;

    btn.disabled = true;
    btn.textContent = '⏳ Running 9 Cryptographic Tests...';
    container.innerHTML = '<div class="alert alert-info">Running real AES-256-GCM &amp; SHA-256 verification suite...</div>';

    try {
        const res = await fetch('/api/run-self-test', { method: 'POST' });
        const data = await res.json();
        let html = data.all_passed
            ? '<div class="alert alert-success">✅ ALL 9 CRYPTOGRAPHIC TESTS PASSED!</div>'
            : '<div class="alert alert-error">❌ Some tests failed.</div>';

        html += '<div class="grid-3">';
        data.tests.forEach(t => {
            html += `
                <div class="mono-box" style="border-color:${t.passed ? 'rgba(16,185,129,0.45)' : 'rgba(244,63,94,0.45)'}">
                    <div style="font-weight:700; color:${t.passed ? '#6ee7b7' : '#fda4af'};">
                        ${t.passed ? '✔' : '✖'} ${t.name}
                    </div>
                    <div style="font-size:0.78rem; color:var(--text-muted); margin-top:0.25rem;">${t.detail}</div>
                </div>
            `;
        });
        html += '</div>';
        container.innerHTML = html;
    } catch (err) {
        container.innerHTML = '<div class="alert alert-error">Error running self-test suite.</div>';
    } finally {
        btn.disabled = false;
        btn.textContent = '🧪 Run All 9 Tests';
    }
}
