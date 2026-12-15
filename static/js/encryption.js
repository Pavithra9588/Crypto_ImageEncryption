(() => {
    const dropzone = document.getElementById('enc-dropzone');
    const fileInput = document.getElementById('enc-file-input');
    const submitBtn = document.getElementById('enc-submit-btn');
    const resetBtn = document.getElementById('enc-reset-btn');
    let selectedFile = null;

    function handleFile(file) {
        if (!file) return;
        selectedFile = file;
        const ext = file.name.includes('.') ? file.name.split('.').pop().toUpperCase() : 'UNKNOWN';
        document.getElementById('meta-name').textContent = file.name;
        document.getElementById('meta-ext').textContent = ext;
        document.getElementById('meta-type').textContent = file.type || 'application/octet-stream';
        document.getElementById('meta-size').textContent = formatBytes(file.size);
        document.getElementById('enc-file-meta').classList.remove('hidden');

        const previewWrap = document.getElementById('enc-image-preview-wrap');
        const previewImg = document.getElementById('enc-image-preview');
        if (['JPG', 'JPEG', 'PNG'].includes(ext)) {
            const reader = new FileReader();
            reader.onload = e => {
                previewImg.src = e.target.result;
                previewWrap.classList.remove('hidden');
            };
            reader.readAsDataURL(file);
        } else {
            previewWrap.classList.add('hidden');
        }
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
        document.getElementById('enc-password').value = '';
        document.getElementById('enc-confirm').value = '';
        document.getElementById('enc-file-meta').classList.add('hidden');
        document.getElementById('enc-output-panel').classList.add('hidden');
        document.getElementById('enc-output-placeholder').classList.remove('hidden');
        document.getElementById('enc-vis-section').classList.add('hidden');
        document.getElementById('enc-alert').innerHTML = '';
    });

    submitBtn.addEventListener('click', async () => {
        const alertBox = document.getElementById('enc-alert');
        const password = document.getElementById('enc-password').value;
        const confirm = document.getElementById('enc-confirm').value;
        alertBox.innerHTML = '';

        if (!selectedFile) {
            alertBox.innerHTML = '<div class="alert alert-error">Please select a file to encrypt.</div>';
            return;
        }
        if (password.length < 4) {
            alertBox.innerHTML = '<div class="alert alert-error">Password must be at least 4 characters.</div>';
            return;
        }
        if (password !== confirm) {
            alertBox.innerHTML = '<div class="alert alert-error">Passwords do not match.</div>';
            return;
        }

        const progWrap = document.getElementById('enc-progress-wrap');
        const progBar = document.getElementById('enc-progress-bar');
        progWrap.classList.remove('hidden');
        progBar.style.width = '40%';
        submitBtn.disabled = true;

        const formData = new FormData();
        formData.append('file', selectedFile);
        formData.append('password', password);
        formData.append('confirm_password', confirm);

        try {
            const res = await fetch('/api/encrypt', { method: 'POST', body: formData });
            const data = await res.json();
            progBar.style.width = '100%';

            if (!res.ok) {
                alertBox.innerHTML = `<div class="alert alert-error">${data.error}</div>`;
                return;
            }

            document.getElementById('enc-output-placeholder').classList.add('hidden');
            document.getElementById('enc-output-panel').classList.remove('hidden');
            document.getElementById('out-filename').textContent = data.encrypted_filename;
            document.getElementById('out-orig-size').textContent = formatBytes(data.original_size);
            document.getElementById('out-enc-size').textContent = formatBytes(data.encrypted_size);
            document.getElementById('out-sha256').textContent = data.sha256_original;
            document.getElementById('enc-download-link').href = data.download_url;

            document.getElementById('vis-filename').textContent = data.filename;
            document.getElementById('vis-step1-hex').textContent = data.first_32_hex.split(' ').slice(0, 16).join(' ');
            document.getElementById('vis-salt').textContent = data.salt_hex;
            document.getElementById('vis-nonce').textContent = data.nonce_hex;
            document.getElementById('vis-masked-key').textContent = data.masked_key;
            document.getElementById('vis-final-ct').textContent = data.visualization.ciphertext_hex;
            document.getElementById('vis-auth-tag').textContent = data.tag_hex;
            document.getElementById('vis-download-link').href = data.download_url;

            document.getElementById('vis-initial-matrix').innerHTML = renderMatrixHTML(
                data.visualization.initial_state,
                'Initial 4×4 State Matrix (First 16 Bytes)',
                false
            );

            const round1 = data.visualization.rounds[1];
            if (round1 && round1.steps) {
                document.getElementById('vis-core-transforms').innerHTML = round1.steps.map(s => `
                    <div class="mono-box">
                        <div style="font-weight:700; color:var(--cyan); margin-bottom:0.4rem;">${s.op}</div>
                        <div style="display:flex; gap:1rem; flex-wrap:wrap; justify-content:center;">
                            ${renderMatrixHTML(s.before, 'Before', false)}
                            ${renderMatrixHTML(s.after, 'After', false)}
                        </div>
                    </div>
                `).join('');
            }

            document.getElementById('enc-vis-section').classList.remove('hidden');
            initAesVisualizer(data.visualization);
        } catch (err) {
            alertBox.innerHTML = '<div class="alert alert-error">Encryption request failed.</div>';
        } finally {
            submitBtn.disabled = false;
            setTimeout(() => { progWrap.classList.add('hidden'); progBar.style.width = '0%'; }, 600);
        }
    });
})();
