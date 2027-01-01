// Small line icons use a shared 24 px view box. Application artwork below
// is authored here; no external icon fonts or network assets are loaded.
const shapes = {
  pin:'M15 3l6 6M14 4l-6 6-4 1 9 9 1-4 6-6M9 15l-6 6',
  close:'M6 6l12 12M18 6L6 18', plus:'M5 12h14M12 5v14', minus:'M5 12h14', max:'M5 5h14v14H5z',
  restore:'M8 8V4h12v12h-4M4 8h12v12H4z', refresh:'M20 10a8 8 0 10-1.8 7M20 4v6h-6',
  up:'M12 20V4m-6 6 6-6 6 6', down:'M12 4v16m-6-6 6 6 6-6', right:'M9 5l7 7-7 7', left:'M15 5l-7 7 7 7',
  chevron:'M6 9l6 6 6-6', check:'M4 12l5 5L20 6', circle:'M21 12a9 9 0 11-18 0 9 9 0 1118 0ZM8 12l3 3 5-6',
  mail:'M3 5h18v14H3zM3 6l9 7 9-7',
  bell:'M4 17h16l-2-3V9a6 6 0 00-12 0v5l-2 3ZM10 20q2 2 4 0M12 2v1',
  wifi:'M2 8q10-9 20 0M5 12q7-6 14 0M8.5 15.5q3.5-3 7 0M12 19h.01',
  clock:'M21 12a9 9 0 11-18 0 9 9 0 1118 0ZM12 7v5l3 2', more:'M5 12h.01M12 12h.01M19 12h.01',
  search:'M17 10a7 7 0 11-14 0 7 7 0 1114 0Zm-2 5 6 6',
  grid:'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  list:'M8 5h13M8 12h13M8 19h13M3 5h.01M3 12h.01M3 19h.01',
  activity:'M2 12h5l3-8 4 16 3-8h5', dashboard:'M3 4h18v13H3zM8 21h8M12 17v4M6 11h3l2-4 2 7 2-4h3',
  disk:'M4 5h16l2 9v4a2 2 0 01-2 2H4a2 2 0 01-2-2v-4L4 5ZM2 14h20M6 17h.01M9 17h.01',
  storage:'M5 4h14l2 6H3l2-6ZM3 10h18v4H3zM3 14h18v6H3zM6 17h.01M9 17h.01',
  cpu:'M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6-3v3m-6 14v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3',
  folder:'M3 6a2 2 0 012-2h5l2 3h7a2 2 0 012 2v9a2 2 0 01-2 2H5a2 2 0 01-2-2ZM3 10h18',
  folders:'M3 6h6l2 2h10v12H3zM6 3h6l2 2h5',
  folderplus:'M3 6h6l2 2h10v12H3zM12 11v6m-3-3h6',
  file:'M6 3h8l5 5v13H5V3zM13 3v6h6M8 13h8m-8 4h5',
  picture:'M3 4h18v16H3zM3 16l5-5 4 4 3-3 6 6M15 8h.01',
  video:'M3 5h13v14H3zM16 10l5-3v10l-5-3z',
  music:'M9 17V5l11-2v12M9 17a3 3 0 11-6 0 3 3 0 016 0Zm11-2a3 3 0 11-6 0 3 3 0 016 0Z',
  code:'M7 7l-5 5 5 5M17 7l5 5-5 5M14 4l-4 16',
  copy:'M8 8h13v13H8zM16 8V3H3v13h5', move:'M3 12h18M12 3v18M8 7l4-4 4 4M8 17l4 4 4-4M7 8l-4 4 4 4m10-8 4 4-4 4',
  trash:'M3 6h18M9 6V3h6v3M5 6l1 15h12l1-15M10 10v7m4-7v7',
  undo:'M3 10h12a6 6 0 010 12h-4M8 5l-5 5 5 5',
  edit:'M4 16L17 3l4 4L8 20l-5 1 1-5ZM14 6l4 4',
  download:'M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5',
  sync:'M3 10a9 9 0 0 1 15.3-4.5L21 9m0-6v6h-6m6 5a9 9 0 0 1-15.3 4.5L3 15m0 6v-6h6',
  upload:'M12 16V4m-5 5 5-5 5 5M4 16v4h16v-4',
  cloud:'M7 18a5 5 0 01-1-10 7 7 0 0113 2 4 4 0 01-1 8ZM12 19V9m-3 3 3-3 3 3',
  warn:'M12 3L2 20h20L12 3ZM12 9v5m0 3h.01',
  network:'M3 7h16l-4-4M21 17H5l4 4M19 7l-4 4M5 17l4-4',
  shield:'M12 2l8 4v6q0 6-8 10-8-4-8-10V6l8-4ZM8 12l3 3 5-6',
  settings:'M9 3l1-1h4l1 3 3 1 2-.5 2 4-2 2v2l2 2-2 4-3-1-2 1-1 3h-4l-1-3-2-1-3 1-2-4 2-2v-2l-2-2 2-4 3 1 2-1zM16 12a4 4 0 11-8 0 4 4 0 018 0Z',
  user:'M16 8a4 4 0 11-8 0 4 4 0 018 0ZM4 21v-2c0-7 16-7 16 0v2',
  users:'M12 8a4 4 0 11-8 0 4 4 0 018 0ZM2 20c0-7 12-7 12 0M16 4a4 4 0 010 8m1 3q5 1 5 5',
  lock:'M5 10h14v11H5zM8 10V7a4 4 0 018 0v3M12 14v3',
  key:'M13 11a5 5 0 11-4-4l4 4Zm-1-1 8-8m-3 3 3 3M14 8l2 2',
  log:'M4 3h16v18H4zM8 8h8M8 12h8m-8 4h5',
  logout:'M10 4H4v16h6m-1-8h12l-5-5m5 5-5 5',
  vm:'M3 3h18v14H3zM8 21h8m-4-4v4M9 10l3-3 3 3-3 3-3-3Z',
  shop:'M4 8h16l1 13H3L4 8zM8 10V6a4 4 0 0 1 8 0v4m-7 4 2 2 4-4',
  docker:'M3 5h8v6H3zM13 5h8v6h-8zM3 13h8v6H3zM13 13h8v6h-8z',
  autotask:'M21.5 11A9.5 9.5 0 1 0 19 18M21.5 5v6h-6M9 8l6 4-6 4Z',
  plugins:'M12 2l9 5v10l-9 5-9-5V7l9-5ZM3 7l9 5 9-5M12 12v10M7.5 4.5l9 5',
  services:'M3 6h4m4 0h10M3 12h10m4 0h4M3 18h4m4 0h10M7 4h4v4H7zM13 10h4v4h-4zM7 16h4v4H7z',
  terminal:'M3 4h18v16H3zM7 9l3 3-3 3m6 0h4', play:'M6 4l14 8-14 8V4Z', stop:'M5 5h14v14H5z',
  power:'M12 3v9m-5-7a9 9 0 1010 0', info:'M21 12a9 9 0 11-18 0 9 9 0 1118 0ZM12 11v5M12 8h.01',
  home:'M3 10l9-7 9 7v11h-6v-7H9v7H3z', sun:'M12 2v2m0 16v2M2 12h2m16 0h2M5 5l2 2m10 10 2 2M5 19l2-2M17 7l2-2M17 12a5 5 0 11-10 0 5 5 0 0110 0Z',
  moon:'M20 15a9 9 0 01-11-11A9 9 0 1020 15Z', heart:'M12 21L3 12C-2 4 8 0 12 7c4-7 14-3 9 5Z',
  eye:'M2 12q10-16 20 0-10 16-20 0ZM15 12a3 3 0 11-6 0 3 3 0 016 0Z',
  restart:'M4 9V3m0 6h6M4 9a8 8 0 11.6 7', arrow:'M4 12h16m-6-6 6 6-6 6',
  full:'M3 9V3h6m6 0h6v6m0 6v6h-6m-6 0H3v-6',
  archive:'M3 3h18v5H3zM5 8v13h14V8m-9 4h4'
}
export function icon(name,size=18) {
  return `<svg class="glyph" aria-hidden="true" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="${name==='more'?3:1.8}"><path d="${shapes[name]||shapes.file}"/></svg>`
}

let serial=0
const tiles = {
  dashboard:['#4acfff','#2362f0',`<path d="M8 37Q17 11 33 15T56 37" fill="none" stroke="#b5ecff" stroke-width="3" opacity=".6"/>
  <path d="M9 37h9l5-11 8 20 7-25 5 16h12" stroke="#fff" stroke-width="4.5" stroke-linecap="round" stroke-linejoin="round" fill="none"/>`],
  grid:['#88c3ff','#4469e5',`<rect x="13" y="13" width="16" height="16" rx="5" fill="white"/><rect x="35" y="13" width="16" height="16" rx="5" fill="#ffe193"/><rect x="13" y="35" width="16" height="16" rx="5" fill="#83f3da"/><rect x="35" y="35" width="16" height="16" rx="5" fill="#ede4ff"/>`],
  sync:['#51dfce','#1477da',`<path d="M11 29A21 21 0 0 1 46 17L52 24M52 11V24H39M53 35A21 21 0 0 1 18 47L12 40M12 53V40H25" fill="none" stroke="#fff" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/><circle cx="32" cy="32" r="5" fill="#abffff"/>`],
  adminfiles:['#69bdfc','#3053be',`<path d="M6 22Q6 14 13 14H26L32 19H51Q58 19 58 26V44Q58 49 53 49H12Q6 49 6 43Z" fill="#174798"/><rect x="11" y="22" width="42" height="22" rx="4" fill="#eefcff"/><path d="M5 31Q5 27 11 27H53Q59 27 59 32L57 45Q56 51 49 51H14Q8 51 7 45Z" fill="#96dfff"/><path d="M41 34 51 38V44Q51 52 41 56 31 52 31 44V38Z" fill="#2360bf" stroke="#fff" stroke-width="2"/><path d="m36 44 4 4 6-7" fill="none" stroke="white" stroke-linecap="round" stroke-width="2.5"/>`],
  files:['#ffe28a','#ff9a25',`<path d="M7 21a6 6 0 016-6h12l6 5h19q7 0 7 6v20q0 6-6 6H13q-6 0-6-6Z" fill="#ee870f"/>
  <rect x="12" y="22" width="40" height="24" rx="3" fill="#ffe9b7"/><rect x="10" y="25" width="44" height="24" rx="4" fill="white"/>
  <path d="M5 33q-.4-5 5-5h44q5 0 5 5l-2 13q-1 6-7 6H14q-6 0-7-6Z" fill="url(#front)" stroke="#fff7b5" stroke-width="1"/><path d="M37 44h12" stroke="#fff" stroke-width="3" stroke-linecap="round"/>`],
  storage:['#63daf2','#1175cc',`<path d="M10 28 16 13q1-3 5-3h22q4 0 5 3l6 15Z" fill="#d5f5ff"/><rect x="9" y="23" width="46" height="31" rx="7" fill="#94bbdc"/><rect x="9" y="21" width="46" height="30" rx="7" fill="#f5fdff"/><path d="M16 30h32M16 41h32" stroke="#3f648b" stroke-width="7" stroke-linecap="round"/><circle cx="45" cy="30" r="2.2" fill="#5affc1"/><circle cx="45" cy="41" r="2.2" fill="#54e4ff"/>`],
  downloads:['#67e7b2','#0aa788',`<path d="M32 13v25M20 28l12 12 12-12" fill="none" stroke="white" stroke-width="6.2" stroke-linecap="round" stroke-linejoin="round"/>
  <path d="M13 40v5q0 6 6 6h26q6 0 6-6v-5" fill="none" stroke="#d5ffed" stroke-width="4.6" stroke-linecap="round"/>`],
  market:['#ffacac','#ef5376',`<path d="M12 25h40v26a3 3 0 0 1-3 3H15a3 3 0 0 1-3-3Z" fill="#fff5ea"/><path d="M14 12h36l6 12q0 10-8 7-5 0-5-5-5 10-11 0-6 10-11 0-7 10-13 0Z" fill="#ffdb98"/><path d="M14 12h8l-3 15c-1 6-11 6-11-1Zm14 0h8l2 14q-6 10-12 0Zm14 0h8l6 14c0 7-10 7-11 1Z" fill="#fff"/><path d="M25 54V42a7 7 0 0 1 14 0v12" fill="#f991a4"/><path d="M18 12h28" stroke="#fff" stroke-linecap="round" stroke-width="4"/>`],
  remote:['#6adbea','#1761d9',`<path d="M19 45a11 11 0 0 1-1-22 15 15 0 0 1 29 2 10 10 0 0 1-1 20Z" fill="#f2fcff"/><path d="M22 34h20m-6-6 6 6-6 6" stroke="#2675cd" stroke-width="4" fill="none" stroke-linecap="round" stroke-linejoin="round"/><circle cx="46" cy="45" r="7" fill="#62f0c6" stroke="#fff" stroke-width="3"/>`],
  system:['#7ad7ff','#2468dc',`<path d="M32 9 51 16v15Q51 47 32 55 13 48 13 31V16Z" fill="#f3ffff"/><path d="M21 31a11 11 0 0 1 19-6l3 3v-7m-1 11a11 11 0 0 1-18 7l-3-3v7M36 28h7M21 36h7" fill="none" stroke="#3b89de" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round"/>`],
  shares:['#59dce5','#018fa3',`<path d="m20 31 24-14M20 32l24 15" stroke="#ccf9fc" stroke-width="5"/><g fill="#fff"><circle cx="18" cy="32" r="9"/><circle cx="45" cy="17" r="8"/><circle cx="45" cy="47" r="8"/></g>`],
  'gn-gn-media':['#ffb3cd','#e55c91',`<path d="M12 14h40v36H12Z" fill="#fff7fb" stroke="#fff7fb" stroke-linejoin="round" stroke-width="4"/><path d="M10 24h44M10 40h44" stroke="#efa2c2" stroke-width="2.5" stroke-dasharray="6 4"/><circle cx="32" cy="32" r="15" fill="#f576a8"/><path d="m28 24 12 8-12 8Z" fill="white" stroke="white" stroke-linejoin="round" stroke-width="2"/>`],
  'gn-gn-space':['#64ddff','#2266dc',`<circle cx="32" cy="32" r="21" stroke="#a3e8ff" stroke-width="8" fill="none"/><path d="M32 11A21 21 0 1 0 53 32" fill="none" stroke="white" stroke-width="8"/><path d="M34 7Q54 10 57 30H34Z" fill="#ffdf85"/>`],
  'gn-gn-watch':['#bbabff','#6774eb',`<circle cx="32" cy="32" r="22" fill="#f3f7ff"/><path d="M11 34h11l6-11 7 20 6-12h11" fill="none" stroke="#5574dc" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/><circle cx="49" cy="15" r="8" fill="#88efc3" stroke="#f3f7ff" stroke-width="2"/>`],
  'gn-gn-notes':['#ffe39c','#ed9c52',`<path d="M15 10h34v35l-9 9H15Z" fill="#fff9ed"/><path d="M22 21h20M22 29h20M22 37h12" stroke="#e39b52" stroke-width="3.5" stroke-linecap="round"/><path d="M40 54V44h9" fill="#ffe0a2"/>`],
  'gn-gn-tasks':['#78e4cd','#1899a8',`<rect x="14" y="12" width="36" height="42" rx="5" fill="white"/><rect x="24" y="8" width="16" height="8" rx="4" fill="#b2f8e3"/><path d="M21 31l8 8 14-15" fill="none" stroke="#22b099" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/>`],
  'gn-gn-shelf':['#afb9ff','#7659dc',`<path d="M11 49h42M16 16v28m10-32v32m11-26 10 24" stroke="white" stroke-width="6" stroke-linecap="round"/>`],
  shop:['#ffb976','#ec4b79',`<path d="M13 24a3 3 0 0 1 3-3h32a3 3 0 0 1 3 3l2 23a5 5 0 0 1-5 5H16a5 5 0 0 1-5-5Z" fill="#fff6ed"/><path d="M23 25v-5a9 9 0 0 1 18 0v5" stroke="#fff" stroke-width="4.5" fill="none" stroke-linecap="round"/><path d="M32 27l3.4 6.9 7.6 1-5.5 5.4 1.3 7.5-6.8-3.6-6.8 3.6 1.3-7.5-5.5-5.4 7.6-1Z" fill="#f37465"/>`],
  docker:['#66d9ff','#1660cf',`<g fill="#f0fcff" stroke="#e6fcff" stroke-width="2" stroke-linejoin="round"><path d="M10 19h18v11H10zm26 0h18v11H36zM10 36h18v11H10zm26 0h18v11H36z"/><path stroke="#297dd7" stroke-width="2.4" d="M16 21v7m6-7v7m20-7v7m6-7v7M16 38v7m6-7v7m20-7v7m6-7v7"/></g>`],
  autotask:['#46deb8','#157c9c',`<path d="M52 29a20 20 0 1 0-5 16m5-28v12H40" stroke="#fff" stroke-width="4.3" fill="none" stroke-linecap="round" stroke-linejoin="round"/><path d="m27 22 15 10-15 10Z" fill="#fff" stroke="#fff" stroke-linejoin="round" stroke-width="2"/>`],
  plugins:['#c19aff','#7350e2',`<g stroke-linejoin="round" stroke-width="2">
  <path d="M32 9 51 19 32 29 13 19Z" fill="#fff" stroke="#fff"/><path d="M12 24 29 33v20L12 43Z" fill="#eadfff" stroke="#eadfff"/>
  <path d="M52 24 35 33v20l17-10Z" fill="#c9bcff" stroke="#c9bcff"/><path d="M22 14 42 25" stroke="#ac85ff" stroke-width="3"/></g>`],
  vm:['#7cb9ff','#4352d7',`<path d="M27 41h10v9h8v4H19v-4h8z" fill="#d0e7ff"/><rect x="8" y="11" width="48" height="35" rx="6" fill="white"/><rect x="11" y="14" width="42" height="27" rx="3" fill="#294dbb"/><path d="M12 38 24 24 32 33 40 21 52 36v4H12Z" fill="#63cef3"/><path d="M12 39 22 32l6 5 9-9 15 10v2H12Z" fill="#87f3d3"/><circle cx="21" cy="21" r="3" fill="#ffe695"/>`],
  terminal:['#506684','#121b36',`<path d="M16 21l11 11-11 11" fill="none" stroke="#f7fcff" stroke-width="5" stroke-linejoin="round" stroke-linecap="round"/><path d="M32 44h15" stroke="#7fffd8" stroke-width="4.5" stroke-linecap="round"/>`],
  policy:['#72dedd','#138ea8',`<path d="M32 9 51 16V31Q51 45 32 55 13 45 13 31V16Z" fill="#f2ffff"/><path d="M32 14 46 19V31Q46 42 32 49Z" fill="#ade9e7"/><path d="M23 31l6 6 12-13" fill="none" stroke="#159bab" stroke-width="4.5" stroke-linejoin="round" stroke-linecap="round"/>`],
  services:['#a4d6ff','#4578e8',`<path d="M14 18h36M14 32h36M14 46h36" stroke="#e9f8ff" stroke-width="5" stroke-linecap="round"/><circle cx="22" cy="18" r="6" fill="#fff"/><circle cx="42" cy="32" r="6" fill="#ffdf88"/><circle cx="28" cy="46" r="6" fill="#fff"/>`],
  settings:['#e6eefb','#8699ba',`<path d="M32 12v40M12 32h40M18 18l28 28m0-28L18 46" stroke="#526080" stroke-width="10" stroke-linecap="round"/>
  <circle cx="32" cy="32" r="18" fill="#536585"/><circle cx="32" cy="32" r="13" fill="#eef5ff"/><circle cx="32" cy="32" r="8" fill="#788aa9"/>`],
  events:['#ffc98b','#f0764d',`<rect x="13" y="11" width="38" height="43" rx="6" fill="#fff8ec"/><rect x="24" y="8" width="16" height="7" rx="3" fill="#996056"/><path d="M22 25h20M22 33h20M22 41h13" stroke="#f79f58" stroke-width="3.5" stroke-linecap="round"/>`],
  trash:['#f3fcff','#aec7e4',`<path d="M15 22h34l-3 27q-.6 5-6 5H24q-5 0-6-5Z" fill="white" stroke="#b2c7df" stroke-width="1.5"/><path d="M24 29l1 17m7-17v17m8-17-1 17" stroke="#93b2cf" stroke-width="3.2" stroke-linecap="round"/><path d="M13 18h38" stroke="#fdfefe" stroke-width="6" stroke-linecap="round"/><path d="M25 16v-3q0-3 3-3h8q3 0 3 3v3" stroke="#fff" stroke-width="3" fill="none"/>`]
}
const pictogram={files:'folder',adminfiles:'folders',system:'shield',policy:'users',events:'log',folder:'folder',folderAdmin:'folders'}
export function tile(id,size=52) {
  const [a,b,drawing]=tiles[id]||tiles[id==='folderAdmin'?'adminfiles':id==='folder'?'files':'grid'],t='tile'+(++serial)
  const symbol=shapes[pictogram[id]||id]||shapes.grid
  return `<svg width="${size}" height="${size}" viewBox="0 0 64 64" class="tile" aria-hidden="true">
    <defs><linearGradient id="${t}" x1=".35" y1="0" x2=".55" y2="1"><stop stop-color="${a}"/><stop offset="1" stop-color="${b}"/></linearGradient>
    <linearGradient id="${t}front" x1="0" y1="0" x2="0" y2="1"><stop stop-color="#ffe783"/><stop offset=".98" stop-color="#ffbd3e"/></linearGradient></defs>
    <g class="tile-color"><rect x="1" y="1" width="62" height="62" rx="15" fill="url(#${t})" stroke="white" stroke-opacity=".42" stroke-width="1"/>
    <path d="M3 27V17Q3 3 17 3H47Q61 3 61 17V27Q37 17 3 27Z" fill="#fff" opacity=".09"/>
    ${drawing.replaceAll('#front','#'+t+'front')}</g>
    <g class="tile-glass"><circle cx="32" cy="32" r="30" fill="url(#${t})" stroke="#fff" stroke-width="2" stroke-opacity=".65"/>
     <circle cx="32" cy="32" r="28" fill="#0d264c" fill-opacity=".22"/><path d="M7 24Q32 6 57 24Q34 34 7 24" fill="#fff" opacity=".21"/></g>
    <g class="tile-line"><rect width="60" height="60" x="2" y="2" rx="18" fill="var(--surface)" stroke="var(--line)" stroke-width="2"/></g>
    <path class="tile-mark" transform="translate(11 11) scale(1.75)" fill="none" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.95" d="${symbol}"/></svg>`
}
let avatarURL=''
export function setAvatar(active){avatarURL=active?'/api/avatar?v='+Date.now():''}
export function avatar(size=30,self=true){
 if(self&&avatarURL)return `<img src="${avatarURL}" class="account-portrait" width="${size}" height="${size}" alt="">`
 return `<svg width="${size}" height="${size}" viewBox="0 0 48 48" aria-hidden="true"><circle cx="24" cy="24" r="24" fill="#7bd9fb"/>
 <path d="M7 26 9 9l12 7q4-1 7 0l11-7 2 17q4 17-17 17T7 26" fill="#fff9ee" stroke="#28486a" stroke-width="2.2" stroke-linejoin="round"/>
 <path d="M12 14l1 7 5-3m18-4-1 7-5-3" fill="#ffa69b"/><g fill="#263c5a"><ellipse cx="17" cy="28" rx="2" ry="3"/><ellipse cx="31" cy="28" rx="2" ry="3"/></g>
 <path d="M21 33q1 2 3 .4 2 2 3-.4" stroke="#263c5a" stroke-width="1.7" fill="none" stroke-linecap="round"/>
 <path d="M11 32h4m18 0h4" stroke="#ffada1" stroke-width="2.5" stroke-linecap="round"/><path d="M21 16h6l-1 6h-4" fill="#ffa35c"/></svg>`
}
