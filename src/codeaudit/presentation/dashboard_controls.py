"""Fixed, offline dashboard controls. No report data enters executable text."""
from base64 import b64encode
import hashlib

STYLE = """
[hidden]{display:none!important}
.controls{display:flex;flex-wrap:wrap;gap:1rem;align-items:end;margin:1rem 0}
.controls label{display:grid;gap:.35rem;font-weight:600;flex:1 1 10rem;min-width:0}
.controls input,.controls select,button{box-sizing:border-box;min-height:44px;
border:1px solid #8397aa;border-radius:8px;padding:.55rem;font:inherit;
color:#16334b;background:white;min-width:0;width:100%}
.controls button{width:auto;cursor:pointer;background:#16465e;color:white}
:focus-visible{outline:3px solid #1479b1;outline-offset:3px}
output{display:block;color:#225673;font-weight:bold}
summary{cursor:pointer;padding:.45rem 0}
.run{padding:.45rem 0;border-bottom:1px solid #d9e3ec}
#trends{width:100%;table-layout:fixed;border-collapse:collapse;font-variant-numeric:tabular-nums}
#trends th,#trends td{text-align:left;padding:.6rem;border-bottom:1px solid #dbe4ec}
#trends th:first-child{width:26%}
.metric{display:flex;align-items:center;gap:.6rem}
.track{flex:1;background:#e6eef5;border-radius:4px;overflow:hidden}
.track i{display:block;border-top:.75rem solid #00786c}
td:last-child .track i{border-color:#4955a4}
.missing{color:#665339}
#dates{margin:1.5rem 0}
#print-view{background:#087363}
.print-summary{display:none}
@media screen and (max-width:620px){
#trends th,#trends td{padding:.35rem;font-size:.85rem}
.metric{display:block}.track{display:block;margin-bottom:.25rem}}
@media print{
@page{margin:14mm}
.controls{display:none}
.print-summary{display:block}
body{font-size:10pt;max-width:none}
header,section,article{padding:6pt;margin:6pt 0}
h2,h3,summary{break-after:avoid}
tr,.run,header{break-inside:avoid}
thead{display:table-header-group}
.track{border-bottom:1px solid #aaa}
}
"""

DATES = """
<div id="dates" hidden>
<p>Dates filter the charts and timeline. The comparison above stays on the latest two runs.</p>
<div class="controls">
<label>From (UTC)<input type="date" id="from"></label>
<label>Through (UTC)<input type="date" id="through"></label>
<button type="button" id="clear-dates">All dates</button>
<button type="button" id="print-view">Print / Save PDF</button>
</div><p class="print-summary" id="print-dates"></p><output id="run-count" aria-live="polite"></output></div>
"""

FILTERS = """
<section id="filters" hidden><h2>Current findings</h2>
<div class="controls">
<label>Search<input id="query" type="search" placeholder="Rule, file or text"></label>
<label>Severity<select id="severity"><option value="">All levels</option>
<option value="critical">Critical</option><option value="high">High</option>
<option value="medium">Medium</option><option value="low">Low</option></select></label>
<label>Order<select id="order"><option value="original">Report order</option>
<option value="high">Highest first</option><option value="low">Lowest first</option>
</select></label><button type="button" id="clear-findings">Reset</button>
</div><output id="finding-count" aria-live="polite"></output>
<p class="print-summary" id="print-filters"></p>
<p>Filters leave the verdict and overall counts unchanged.</p></section>
"""

SCRIPT = """
(() => {
  const byId = id => document.getElementById(id);
  const runs = Array.from(document.querySelectorAll('.run'));
  const trends = Array.from(document.querySelectorAll('#trends tbody tr'));
  const findings = Array.from(document.querySelectorAll('article'));
  const levels = ['low','medium','high','critical'];
  const query = byId('query'), severity = byId('severity'), order = byId('order');
  const start = byId('from'), end = byId('through');
  function dates() {
    const invalid = start.value && end.value && start.value > end.value;
    let shown = 0;
    for (const row of runs) {
      const day = row.dataset.day;
      row.hidden = !!((start.value && day < start.value) || (end.value && day > end.value));
      if (!row.hidden) shown++;
    }
    for (const row of trends) {
      const day = row.dataset.day;
      row.hidden = !!((start.value && day < start.value) || (end.value && day > end.value));
    }
    byId('trends').hidden = !shown;
    byId('print-view').disabled = !!invalid;
    byId('print-dates').textContent = 'UTC range · ' + (start.value || 'earliest') +
      ' to ' + (end.value || 'latest');
    byId('run-count').textContent = invalid ? 'Choose a start date on or before the end date.'
      : shown ? shown + ' of ' + runs.length + ' runs' : 'No runs in this date range.';
  }
  function filter() {
    const text = query.value.trim().toLowerCase();
    let shown = 0;
    for (const row of findings) {
      row.hidden = !!((severity.value && row.className !== severity.value)
        || !row.textContent.toLowerCase().includes(text));
      if (!row.hidden) shown++;
    }
    byId('finding-count').textContent = shown ? shown + ' of ' + findings.length + ' findings'
      : findings.length ? 'No matching findings.' : 'No findings in this run.';
  }
  function sort() {
    const rows = findings.slice();
    if (order.value !== 'original') {
      const direction = order.value === 'high' ? -1 : 1;
      rows.sort((a,b) => direction * (levels.indexOf(a.className) - levels.indexOf(b.className)));
    }
    const list = byId('finding-list');
    for (const row of rows) list.appendChild(row);
  }
  function printSummary() {
    byId('print-filters').textContent = 'Search · ' + (query.value.trim() || 'all') +
      ' / Severity · ' + (severity.value || 'all') + ' / Order · ' +
      order.options[order.selectedIndex].text;
  }
  window.addEventListener('beforeprint', printSummary);
  byId('print-view').addEventListener('click', () => {
    printSummary();
    window.print();
  });
  start.addEventListener('input', dates);
  end.addEventListener('input', dates);
  query.addEventListener('input', filter);
  severity.addEventListener('change', filter);
  order.addEventListener('change', sort);
  byId('clear-dates').addEventListener('click', () => {
    start.value = end.value = '';
    dates();
  });
  byId('clear-findings').addEventListener('click', () => {
    query.value = severity.value = '';
    order.value = 'original';
    sort();
    filter();
  });
  dates();
  sort();
  filter();
  byId('dates').hidden = byId('filters').hidden = false;
})();
"""

SCRIPT_HASH = b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode("ascii")
