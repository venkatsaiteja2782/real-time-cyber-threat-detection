let chart;
function badge(s){return `<span class="severity ${s}">${s}</span>`}
async function refresh(){
 try{
  const r=await fetch('/api/dashboard'); if(r.status===401||r.status===302){location.href='/login';return}
  const d=await r.json();
  document.getElementById('total').textContent=d.total;
  document.getElementById('threats').textContent=d.threats;
  document.getElementById('agent').textContent=d.events.length?'Receiving':'Waiting';
  document.getElementById('last-update').textContent=d.events.length?'Latest event received':'Start the Windows agent';
  document.getElementById('updated').textContent='Updated '+new Date().toLocaleTimeString();
  const body=document.getElementById('events');
  body.innerHTML=d.events.length?d.events.map(e=>`<tr><td>${new Date(e.created_at).toLocaleString()}</td><td>${escapeHtml(e.event_type)}</td><td>${badge(e.severity)}</td><td>${escapeHtml(e.message)}</td><td>${escapeHtml(e.source)}</td></tr>`).join(''):'<tr><td colspan="5" class="empty">No events yet. Start agent.py on your Windows PC.</td></tr>';
  const labels=['Info','Low','Medium','High','Critical'];const vals=labels.map(x=>d.severity[x.toLowerCase()]||0);
  if(chart){chart.data.datasets[0].data=vals;chart.update()}
  else chart=new Chart(document.getElementById('severityChart'),{type:'bar',data:{labels,datasets:[{label:'Events',data:vals,backgroundColor:['#6485ba','#56b9a8','#e8b65e','#e87979','#b86caa'],borderRadius:6}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{x:{ticks:{color:'#9aa9c0'},grid:{display:false}},y:{beginAtZero:true,ticks:{color:'#9aa9c0',precision:0},grid:{color:'#263249'}}}}});
 }catch(e){document.getElementById('updated').textContent='Connection issue; retrying…'}
}
function escapeHtml(v){return String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
refresh();setInterval(refresh,5000);
