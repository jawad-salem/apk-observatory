// The HTML evidence list remains available with JavaScript disabled.
const map = document.querySelector("#evidence-map");
const svg = map.querySelector("svg");
const sources = [...map.querySelectorAll("[data-source]")];
const topics = [...map.querySelectorAll("[data-topic]")];
const reset = document.querySelector("#show-map");
const articles = [...document.querySelectorAll("[data-detail]")];
const caption = document.querySelector("#map-selection");
map.hidden = reset.hidden = false;

const edges = [];
for (const source of sources) {
  const ids = source.dataset.links.split(" ");
  for (const topic of topics) {
    if (!ids.includes(topic.dataset.topic)) continue;
    const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
    edges.push({ source, topic, path });
    svg.appendChild(path);
  }
}

function drawMap() {
  const box = svg.getBoundingClientRect();
  for (const { source, topic, path } of edges) {
    const left = source.getBoundingClientRect();
    const right = topic.getBoundingClientRect();
    const x1 = left.right - box.left;
    const x2 = right.left - box.left;
    const mid = (x1 + x2) / 2;
    const y1 = left.top + left.height / 2 - box.top;
    const y2 = right.top + right.height / 2 - box.top;
    path.setAttribute("d", `M${x1},${y1} C${mid},${y1} ${mid},${y2} ${x2},${y2}`);
  }
}

const filter = document.querySelector("#map-filter");
let selected = null;
if (filter) {
  document.querySelector("#map-search").hidden = false;
  filter.addEventListener("input", () => selectNode(selected));
}

function selectNode(node) {
  selected = node;
  const query = filter?.value.toLowerCase().trim();
  const related = new Set();
  for (const { source, topic, path } of edges) {
    const active = !node || node === source || node === topic;
    path.classList.toggle("quiet", !active);
    if (active) {
      related.add(source);
      related.add(topic);
      svg.appendChild(path);
    }
  }
  for (const item of [...sources, ...topics]) {
    item.setAttribute("aria-pressed", String(item === node));
    item.classList.toggle("quiet", !related.has(item));
  }
  const label = node?.dataset.source;
  for (const article of articles) {
    const visible = topics.find(item => item.dataset.topic === article.dataset.detail);
    let matched = false;
    for (const row of article.querySelectorAll("[data-owner]")) {
      row.hidden = (!!label && label !== row.dataset.owner) ||
        (!!query && !row.textContent.toLowerCase().includes(query));
      if (!row.hidden) matched = true;
    }
    article.hidden = !related.has(visible) || !matched;
  }
  if (filter) document.querySelector("#map-empty").hidden = articles.some(a => !a.hidden);
  caption.textContent = node ? "Evidence · " + node.textContent : "All evidence";
}
for (const item of [...sources,...topics]) {
  item.addEventListener("click", () => selectNode(item.getAttribute("aria-pressed") === "true" ? null : item));
}
reset.addEventListener("click", () => { if (filter) filter.value = ""; selectNode(null); });
const initial = topics.find(item => "#topic-" + item.dataset.topic === location.hash);
selectNode(initial || null);
drawMap();
new ResizeObserver(drawMap).observe(map);
document.fonts.ready.then(drawMap);
if (initial) document.getElementById(location.hash.slice(1)).scrollIntoView();
