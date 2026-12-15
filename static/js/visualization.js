let _visData = null;
let _visIndex = 0;
let _visTimer = null;

function renderMatrixHTML(matrix, title, clickable = false) {
    let html = `<div style="text-align:center;"><div style="font-size:0.82rem; color:var(--text-muted); margin-bottom:0.35rem;">${title}</div><div class="aes-matrix">`;
    for (let r = 0; r < 4; r++) {
        for (let c = 0; c < 4; c++) {
            const val = matrix[r][c];
            const clickAttr = clickable ? `onclick="inspectCell('${val}', ${r}, ${c}, this)"` : '';
            html += `<div class="aes-cell" ${clickAttr}>${val}</div>`;
        }
    }
    html += '</div></div>';
    return html;
}

function inspectCell(hexVal, r, c, el) {
    document.querySelectorAll('.aes-cell.selected').forEach(x => x.classList.remove('selected'));
    el.classList.add('selected');
    const info = document.getElementById('cell-inspector-msg');
    if (info) {
        info.innerHTML = `Selected Cell [Row ${r}, Col ${c}]: <strong>0x${hexVal}</strong> (Decimal: ${parseInt(hexVal, 16)}, Binary: ${parseInt(hexVal, 16).toString(2).padStart(8, '0')})`;
    }
}

function renderRound(index) {
    if (!_visData || !_visData.rounds.length) return;
    _visIndex = Math.max(0, Math.min(index, _visData.rounds.length - 1));
    const roundObj = _visData.rounds[_visIndex];

    const select = document.getElementById('vis-round-select');
    if (select) select.value = _visIndex;

    let html = `
        <div class="alert alert-info">
            <strong>${roundObj.name}</strong> — Click any matrix cell to inspect its hex, decimal, and binary value.
            <div id="cell-inspector-msg" style="margin-top:0.35rem; font-size:0.84rem;"></div>
        </div>
        <div style="display:flex; flex-wrap:wrap; gap:1.5rem; justify-content:center; align-items:flex-start;">
            ${renderMatrixHTML(roundObj.before, 'State Before Round', true)}
            ${renderMatrixHTML(roundObj.round_key, `Round Key (${roundObj.round})`, false)}
            ${renderMatrixHTML(roundObj.after, 'State After Round', true)}
        </div>
        <div class="mt-2">
            <h4>Operations in ${roundObj.name}:</h4>
            <div class="grid-2 mt-1">
    `;

    roundObj.steps.forEach(step => {
        let extra = '';
        if (step.op === 'MixColumns' && step.col0_before) {
            extra = `<div style="font-size:0.78rem; color:#7dd3fc; margin-top:0.4rem;">
                Col 0 GF(2⁸) Mix: [${step.col0_before.join(', ')}] → [${step.col0_after.join(', ')}]
            </div>`;
        }
        html += `
            <div class="mono-box">
                <div style="font-weight:700; color:var(--cyan); margin-bottom:0.4rem;">${step.op}</div>
                <div style="display:flex; gap:1rem; flex-wrap:wrap; justify-content:center;">
                    ${renderMatrixHTML(step.before, 'Before', false)}
                    ${renderMatrixHTML(step.after, 'After', false)}
                </div>
                ${extra}
            </div>
        `;
    });

    html += '</div></div>';
    const detailEl = document.getElementById('vis-round-detail');
    if (detailEl) detailEl.innerHTML = html;
}

function initAesVisualizer(visData) {
    _visData = visData;
    _visIndex = 0;
    if (_visTimer) {
        clearInterval(_visTimer);
        _visTimer = null;
    }

    const select = document.getElementById('vis-round-select');
    if (select) {
        select.innerHTML = visData.rounds
            .map((r, i) => `<option value="${i}">${r.name}</option>`)
            .join('');
        select.onchange = () => renderRound(parseInt(select.value, 10));
    }

    const prevBtn = document.getElementById('vis-prev-btn');
    const nextBtn = document.getElementById('vis-next-btn');
    const playBtn = document.getElementById('vis-play-btn');
    const pauseBtn = document.getElementById('vis-pause-btn');
    const resetBtn = document.getElementById('vis-reset-btn');

    if (prevBtn) prevBtn.onclick = () => renderRound(_visIndex - 1);
    if (nextBtn) nextBtn.onclick = () => renderRound(_visIndex + 1);
    if (resetBtn) resetBtn.onclick = () => {
        if (_visTimer) clearInterval(_visTimer);
        _visTimer = null;
        renderRound(0);
    };
    if (playBtn) playBtn.onclick = () => {
        if (_visTimer) clearInterval(_visTimer);
        _visTimer = setInterval(() => {
            if (_visIndex < _visData.rounds.length - 1) {
                renderRound(_visIndex + 1);
            } else {
                clearInterval(_visTimer);
                _visTimer = null;
            }
        }, 1200);
    };
    if (pauseBtn) pauseBtn.onclick = () => {
        if (_visTimer) {
            clearInterval(_visTimer);
            _visTimer = null;
        }
    };

    const keyExpPanel = document.getElementById('vis-key-exp-panel');
    if (keyExpPanel && visData.key_expansion_steps) {
        keyExpPanel.innerHTML = visData.key_expansion_steps.map(s =>
            `<div>w[${s.word_index}] (${s.operation}): ${s.prev_word.join(' ')} → <strong>${s.result_word.join(' ')}</strong></div>`
        ).join('');
    }

    renderRound(0);
}
