(() => {
    const dropzone = document.getElementById('dec-dropzone');
    const fileInput = document.getElementById('dec-file-input');
    const submitBtn = document.getElementById('dec-submit-btn');
    const resetBtn = document.getElementById('dec-reset-btn');
    let selectedFile = null;

    function handleFile(file) {
        if (!file) return;
        selectedFile = file;
        document.getElementById('dec-meta-name').textContent = file.name;
        document.getElementById('dec-meta-size').textContent = formatBytes(file.size);
        document.getElementById('dec-file-meta').classList.remove('hidden');
    }

    dropzone.addEventListener('click', () => fileInput.click());
    fileInput.addEventListener('change', () => handleFile(fileInput.files[0]));
    dropzone.addEventListener('dragover', e => { e.preventDefault(); dropzone.classList.add('dragover'); });
    dropzone.addEventListener('dragleave', () => dropzone.classList.remove('dragover'));
    dropzone.addEventListener('drop', e => {
        e.preventDefault();
        dropzone.classList.remove('dragover');
        handleFile(e.dataTransfer.files[0]);
    });

    resetBtn.addEventListener('click', () => {
        selectedFile = null;
        fileInput.value = '';
        document.getElementById('dec-password').value = '';
        document.getElementById('dec-file-meta').classList.add('hidden');
        document.getElementById('dec-output-panel').classList.add('hidden');
        document.getElementById('dec-vis-section').classList.add('hidden');
        document.getElementById('dec-alert').innerHTML = '';
    });

    submitBtn.addEventListener('click', async () => {
        const alertBox = document.getElementById('dec-alert');
        const password = document.getElementById('dec-password').value;
        alertBox.innerHTML = '';

        if (!selectedFile) {
            alertBox.innerHTML = '<div class="alert alert-error">Please select a .aes file to decrypt.</div>';
            return;
        }
        if (!password) {
            alertBox.innerHTML = '<div class="alert alert-error">Please enter the decryption password.</div>';
            return;
        }

        const progWrap = document.getElementById('dec-progress-wrap');
        const progBar = document.getElementById('dec-progress-bar');
        progWrap.classList.remove('hidden');
        progBar.style.width = '45%';
        submitBtn.disabled = true;

        const formData = new FormData();
        formData.append('file', selectedFile);
        formData.append('password', password);

        try {
            const res = await fetch('/api/decrypt', { method: 'POST', body: formData });
            const data = await res.json();
            progBar.style.width = '100%';

            if (!res.ok) {
                document.getElementById('dec-output-panel').classList.add('hidden');
                alertBox.innerHTML = `<div class="alert alert-error">${data.error}</div>`;
                return;
            }

            document.getElementById('dec-output-panel').classList.remove('hidden');
            document.getElementById('dec-out-name').textContent = data.original_filename;
            document.getElementById('dec-out-size').textContent = formatBytes(data.decrypted_size);
            document.getElementById('dec-out-orig-sha256').textContent = data.sha256_original;
            document.getElementById('dec-out-sha256').textContent = data.sha256_decrypted;
            document.getElementById('dec-download-link').href = data.download_url;

            const decVisSection = document.getElementById('dec-vis-section');
            decVisSection.classList.remove('hidden');
            const detail = document.getElementById('dec-round-detail');
            let decIdx = 0;
            const rounds = data.visualization.rounds;

            const renderDecRound = idx => {
                decIdx = Math.max(0, Math.min(idx, rounds.length - 1));
                const r = rounds[decIdx];
                detail.innerHTML = `
                    <div class="alert alert-info"><strong>${r.name}</strong></div>
                    <div style="display:flex; flex-wrap:wrap; gap:1.5rem; justify-content:center;">
                        ${renderMatrixHTML(r.before, 'Before', false)}
                        ${renderMatrixHTML(r.round_key, 'Round Key', false)}
                        ${renderMatrixHTML(r.after, 'After', false)}
                    </div>
                `;
            };

            document.getElementById('dec-prev-btn').onclick = () => renderDecRound(decIdx - 1);
            document.getElementById('dec-next-btn').onclick = () => renderDecRound(decIdx + 1);
            renderDecRound(0);
        } catch (err) {
            alertBox.innerHTML = '<div class="alert alert-error">Decryption request failed.</div>';
        } finally {
            submitBtn.disabled = false;
            setTimeout(() => { progWrap.classList.add('hidden'); progBar.style.width = '0%'; }, 600);
        }
    });
})();
