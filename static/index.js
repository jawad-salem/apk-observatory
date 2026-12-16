const themeButton = document.querySelector("#theme");
function setTheme(theme) {
  document.documentElement.dataset.theme = theme;
  themeButton.textContent = theme === "dark" ? "Light theme" : "Dark theme";
}
if (themeButton) {
  let theme = matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  try { theme = localStorage.getItem("theme") || theme; } catch {}
  setTheme(theme);
  themeButton.hidden = false;
  themeButton.addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    setTheme(next);
    try { localStorage.setItem("theme", next); } catch {}
  });
}

const upload = document.querySelector("#upload");
const copyManifest = document.querySelector("#copy-manifest");
if (copyManifest && navigator.clipboard) {
  copyManifest.hidden = false;
  copyManifest.addEventListener("click", async () => {
    const status = document.querySelector("#copy-status");
    try {
      await navigator.clipboard.writeText(document.querySelector("#manifest-xml").textContent);
      status.textContent = "Manifest copied.";
    } catch {
      status.textContent = "Clipboard unavailable. Use Download XML.";
    }
  });
}

if (upload) {
  const input = upload.querySelector('#apk');
  const drop = upload.querySelector('#drop');
  const browse = upload.querySelector('#browse');
  const submit = upload.querySelector('#submit');
  const status = upload.querySelector('#progress');
  const queue = upload.querySelector('#queue');
  const prompt = document.querySelector('#prompt');
  const split = document.querySelector('#split-mode');
  const choice = document.querySelector('#split-choice');
  choice.hidden = true;
  let files = [];
  function labelSubmit() {
    submit.textContent = split.checked ? 'Analyze split app' : files.length > 1 ? 'Analyze ' + files.length + ' packages' : 'Analyze package';
  }
  split.addEventListener('change', labelSubmit);
  let busy = false;
  browse.hidden = false;
  submit.hidden = true;
  input.multiple = true;
  input.required = false;
  input.hidden = true;

  function select(items) {
    if (busy) return;
    files = Array.from(items);
    queue.replaceChildren();
    status.textContent = '';
    queue.hidden = submit.hidden = !files.length;
    browse.textContent = files.length ? 'Change files' : 'Choose files';
    choice.hidden = files.length < 2 || !files.every(file => /\.apk$/i.test(file.name));
    split.checked = false;
    labelSubmit();
    prompt.textContent = files.length ? 'Ready to scan' : 'Drop Android packages here';
    for (const file of files) {
      const row = document.createElement('li');
      const title = document.createElement('b');
      title.textContent = file.name;
      const state = document.createElement('span');
      state.textContent = 'Waiting';
      row.append(title, state);
      queue.append(row);
    }
  }
  browse.addEventListener('click', () => input.click());
  input.addEventListener('change', () => select(input.files));
  for (const event of ['dragover','drop']) {
    window.addEventListener(event, e => e.preventDefault());
  }
  drop.addEventListener('dragover', () => drop.classList.add('over'));
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', event => {
    drop.classList.remove('over');
    if (event.dataTransfer.files.length) select(event.dataTransfer.files);
  });

  function send(file, state, retry = true) {
    return new Promise((resolve,reject) => {
      const body = new FormData();
      if (Array.isArray(file)) {
        for (const part of file) body.append('apk',part);
        body.append('group','splits');
      } else body.append('apk', file);
      body.append('view','queue');
      const xhr = new XMLHttpRequest();
      xhr.open('POST',upload.action);
      xhr.setRequestHeader('X-CSRF-Token',document.querySelector('meta[name="csrf-token"]').content);
      xhr.setRequestHeader('Accept','application/json');
      xhr.responseType = 'json';
      xhr.upload.onprogress = e => {
        if (e.lengthComputable) state.textContent = 'Uploading ' + Math.floor(e.loaded/e.total*100) + '%';
      };
      xhr.onerror = () => reject(new Error('Connection lost. Check your recent scans.'));
      xhr.onload = () => {
        if (xhr.status === 202 && xhr.response?.status_url) resolve(xhr.response.status_url);
        else if (xhr.status === 429 && retry) {
          state.textContent = 'Waiting for the upload limit to reset';
          setTimeout(() => send(file, state, false).then(resolve, reject), 61000);
        } else reject(new Error(xhr.response?.error || (xhr.status === 413 ? 'File too large.' : 'Upload unavailable. Check your session.')));
      };
      xhr.send(body);
    });
  }
  async function scan(file, state) {
    const parts = Array.isArray(file) ? file : [file];
    if (!parts.every(p => /\.(apks?|xapk|apkm|aab)$/i.test(p.name))) throw new Error('Choose an Android package.');
    if (parts.reduce((n,p) => n+p.size,0) > Number(upload.dataset.limit)) throw new Error('Package exceeds the size limit.');
    const url = await send(file,state);
    while (true) {
      const response = await fetch(url,{cache:'no-store'});
      if (response.redirected) throw new Error('Sign in again to view this scan.');
      const job = await response.json();
      if (!response.ok || job.error) throw new Error(job.error || 'Scan unavailable.');
      state.textContent = job.stage;
      if (job.state === 'done') {
        const link = document.createElement('a');
        link.href = job.analysis_url;
        link.textContent = job.cached ? 'Open saved report' : 'View report';
        state.replaceChildren(link);
        return job.analysis_url;
      }
      await new Promise(resolve => setTimeout(resolve, 900));
    }
  }
  upload.addEventListener('submit', async event => {
    event.preventDefault();
    if (busy || !files.length) return;
    if (split.checked) {
      files = [files];
      const row = queue.firstElementChild;
      row.querySelector('b').textContent = 'Split app · ' + files[0].length + ' APKs';
      queue.replaceChildren(row);
      choice.hidden = true;
    }
    busy = browse.disabled = input.disabled = submit.disabled = true;
    let done = 0;
    prompt.textContent = 'Analyzing packages';
    for (const [index,file] of files.entries()) {
      status.textContent = 'Scanning ' + (index+1) + ' of ' + files.length;
      const state = queue.children[index].lastElementChild;
      state.classList.remove('error');
      try {
        const url = await scan(file,state);
        done++;
        if (files.length === 1) { location.assign(url); return; }
      } catch(error) {
        state.classList.add('error');
        state.textContent = error.message;
      }
    }
    status.textContent = done + ' of ' + files.length + ' completed. ';
    if (done) {
      const refresh = document.createElement('a');
      refresh.href = '/';
      refresh.textContent = 'Refresh history';
      status.append(refresh);
    }
    prompt.textContent = done ? 'Scan complete' : 'Check your files';
    busy = browse.disabled = input.disabled = submit.disabled = false;
    submit.hidden = true;
    input.value = '';
    browse.textContent = 'Choose files';
  });
}
