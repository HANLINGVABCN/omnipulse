import React, {useEffect, useRef, useState} from 'react';
import {api, authHeaders, sshApiUrl} from '../api.js';
import {ws} from '../ws.js';
import {collectWorkspaceDrop, workspaceSelection, workspaceUploadBody} from '../workspace-upload.js';

const SKELETON_WIDTHS = ['38%', '54%', '28%', '46%', '62%', '34%', '44%'];
const DBL_TAP_MS = 380;
const full = (parent,name) => parent ? parent+'/'+name : name;
const WS_DRAG_MIME = 'application/x-omnipulse-workspace-items';
const size = entry => entry.directory ? '—' : entry.size<1024 ? entry.size+' B' : entry.size<1048576 ? (entry.size/1024).toFixed(1)+' KB' : (entry.size/1048576).toFixed(1)+' MB';
const time = value => value ? new Date(value).toLocaleString('zh-CN',{month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hour12:false}).replaceAll('/','-') : '—';
let clipboard = null;

function hasFileTransfer(dt) {
  if (!dt) return false;
  const types = Array.from(dt.types || []);
  if (types.some((t) => t === 'Files' || t === 'files')) return true;
  if (dt.items && Array.from(dt.items).some((it) => it.kind === 'file')) return true;
  return false;
}

function hasWorkspaceDrag(dt) {
  if (Array.isArray(window.__omnipulseWsDragItems) && window.__omnipulseWsDragItems.length > 0) return true;
  if (!dt) return false;
  const types = Array.from(dt.types || []);
  return types.includes(WS_DRAG_MIME);
}

function readWorkspaceDragItems(dt) {
  if (dt) {
    try {
      const raw = dt.getData(WS_DRAG_MIME);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed) && parsed.length) return parsed;
      }
    } catch {}
  }
  return Array.isArray(window.__omnipulseWsDragItems) ? window.__omnipulseWsDragItems : [];
}

export default function WorkspaceFiles({config,configLoaded=true,active,mobile=false,session,onPath,onConfigure,onOpenTerminal}) {
  const enabled = !!(configLoaded && config?.enabled);
  const path = session.path||'';
  const parentPath = path ? path.split('/').slice(0,-1).join('/') : '';
  const [entries,setEntries] = useState([]), [input,setInput] = useState('/workspace/'+path), [selected,setSelected] = useState(new Set());
  const [busy,setBusy] = useState(false), [navTarget,setNavTarget] = useState(null), [error,setError] = useState(''), [menu,setMenu] = useState(null), [prompt,setPrompt] = useState(null), [editing,setEditing] = useState(null);
  const [sort,setSort] = useState({key:'name',descending:false}), [drag,setDrag] = useState(false), [dropFolder,setDropFolder] = useState(null), [dropParent,setDropParent] = useState(false), [draggingNames,setDraggingNames] = useState(() => new Set());
  const [progress,setProgress] = useState(null), [clipVersion,setClipVersion] = useState(0);
  const uploadInput = useRef(null), folderInput = useRef(null), listRef = useRef(null), request = useRef(null), locked = useRef(false);
  const lastTapRef = useRef({ name: '', at: 0 }), suppressDblUntilRef = useRef(0);
  const load = async (target=path) => {
    if(!enabled) return;
    const result = await api('/workspace/files?path='+encodeURIComponent(target));
    setEntries(result.entries||[]);setSelected(new Set());setError('');setInput('/workspace'+(target ? '/'+target : ''));
    if(target!==path) {
      onPath(target);
      if(listRef.current) listRef.current.scrollTop = 0;
    }
  };
  useEffect(() => {
    setInput('/workspace'+(path ? '/'+path : ''));
    if(!enabled) { setEntries([]); setSelected(new Set()); setError(''); return; }
    if(active) load().catch(e=>setError(e.message));
  },[active,path,enabled,config?.directory]);
  useEffect(() => {
    const click = event => {if(!event.target.closest('.fm-menu')) setMenu(null);};
    const changed = () => setClipVersion(value=>value+1);
    const clearDrag = () => {
      window.__omnipulseWsDragItems = null;
      setDrag(false);setDropFolder(null);setDropParent(false);setDraggingNames(new Set());
    };
    document.addEventListener('mousedown',click);
    window.addEventListener('omnipulse-ssh-workspace-clipboard',changed);
    window.addEventListener('dragend',clearDrag,true);
    const off = ws.on('workspace-files-changed',() => {if(active&&enabled) load().catch(e=>setError(e.message));});
    return () => {off();document.removeEventListener('mousedown',click);window.removeEventListener('omnipulse-ssh-workspace-clipboard',changed);window.removeEventListener('dragend',clearDrag,true);};
  },[active,path,enabled]);
  useEffect(() => () => request.current?.abort(),[]);
  const act = async (fn,refresh=true) => {
    if(locked.current) return;
    locked.current=true;setBusy(true);setError('');
    try {await fn();if(refresh) await load();} catch(e) {setError(e.message);await load().catch(()=>{});} finally {locked.current=false;setBusy(false);}
  };
  const action = (name,args) => api('/workspace/action','POST',{name,arguments:args});
  const navigate = (target) => act(async () => {
    lastTapRef.current = { name: '', at: 0 };
    const changing = target !== path;
    if (changing) {
      setNavTarget(target);
      setInput('/workspace' + (target ? '/' + target : ''));
      if (listRef.current) listRef.current.scrollTop = 0;
    }
    try {
      await load(target);
    } finally {
      if (changing) setNavTarget(null);
    }
  }, false);
  const sorted = [...entries].sort((a,b) => {
    if(a.directory!==b.directory) return a.directory ? -1 : 1;
    const value = sort.key==='name' ? a.name.localeCompare(b.name,undefined,{numeric:true,sensitivity:'base'}) : (a[sort.key]||0)-(b[sort.key]||0);
    return sort.descending ? -value : value;
  });
  const chosen = sorted.filter(entry=>selected.has(entry.name));
  const read = entry => act(async () => {const value=await action('workspace_read',{path:full(path,entry.name)});setEditing(value);});
  const download = entry => act(async () => {
    const filePath=full(path,entry.name);
    if(/Android/i.test(navigator.userAgent)) {await api('/workspace/user-download','POST',{path:filePath});return;}
    const response=await fetch(sshApiUrl('/workspace/download?path='+encodeURIComponent(filePath)), { credentials: 'same-origin', headers: authHeaders() });
    if(!response.ok) throw Error((await response.json()).error);
    const url=URL.createObjectURL(await response.blob()),anchor=document.createElement('a');anchor.href=url;anchor.download=entry.name;anchor.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
  });
  const upload = (selection,target=path) => act(async () => {
    const value=await selection;
    if(!value.files.length&&!value.directories.length) return;
    await new Promise((resolve,reject) => {
      const xhr = new XMLHttpRequest();request.current=xhr;
      xhr.open('POST', sshApiUrl('/workspace/upload?path='+encodeURIComponent(target)));
      xhr.withCredentials = true;
      const hdrs = authHeaders();
      Object.entries(hdrs).forEach(([k, v]) => { try { xhr.setRequestHeader(k, v); } catch {} });
      xhr.upload.onprogress = event => setProgress({percent:event.lengthComputable ? Math.floor(event.loaded/event.total*100) : 0,count:value.files.length});
      xhr.onload = () => {request.current=null;setProgress(null);let data;try {data=JSON.parse(xhr.responseText);} catch {reject(Error('上传响应无效'));return;}xhr.status>=200&&xhr.status<300 ? resolve(data) : reject(Error(data.error||'上传失败'));};
      xhr.onerror = () => {request.current=null;setProgress(null);reject(Error('上传中断，请刷新查看已保存的文件'));};
      xhr.onabort = () => {request.current=null;setProgress(null);reject(Error('已取消上传，已完成的文件保留'));};
      setProgress({percent:0,count:value.files.length});xhr.send(workspaceUploadBody(value));
    });
  });
  const moveOrCopyInternal = (items, targetDir, copyOnly = false) => {
    const srcPaths = items.map((x) => x.path).filter(Boolean);
    if (!srcPaths.length) return;
    const valid = srcPaths.filter((p) => {
      if (p === targetDir) return false;
      if (targetDir && targetDir.startsWith(p + '/')) return false;
      const srcParent = p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '';
      if (!copyOnly && srcParent === targetDir) return false;
      return true;
    });
    if (!valid.length) return;
    act(() => action('workspace_copy', { paths: valid, path: targetDir, move: !copyOnly }));
  };
  const drop = (event, target = path) => {
    const isWs = hasWorkspaceDrag(event.dataTransfer);
    const isFiles = !isWs && hasFileTransfer(event.dataTransfer);
    if (!isWs && !isFiles) return;
    event.preventDefault();
    event.stopPropagation();
    setDrag(false);
    setDropFolder(null);
    setDropParent(false);
    setDraggingNames(new Set());
    if (isWs) {
      const items = readWorkspaceDragItems(event.dataTransfer);
      window.__omnipulseWsDragItems = null;
      moveOrCopyInternal(items, target, event.altKey);
      return;
    }
    const selection = collectWorkspaceDrop(event.dataTransfer);
    upload(selection, target);
  };
  const uploadFolder = () => {
    if(!/Android/i.test(navigator.userAgent)){folderInput.current.click();return;}
    act(async()=>{
      await api('/workspace/user-upload-folder','POST',{path});
      try{for(;;){await new Promise(resolve=>setTimeout(resolve,700));const state=await api('/workspace/user-upload-status');
        if(state.phase==='failed')throw Error(state.error||'文件夹上传失败');
        if(['done','cancelled'].includes(state.phase))break;
        if(state.phase==='copying')setProgress({native:true,count:state.files||0});
      }}finally{setProgress(null);}
    });
  };
  const copy = move => {clipboard={directory:config.directory,paths:chosen.map(entry=>full(path,entry.name)),move};window.dispatchEvent(new Event('omnipulse-ssh-workspace-clipboard'));};
  const paste = () => act(async () => {if(!clipboard||clipboard.directory!==config.directory) return;await action('workspace_copy',{paths:clipboard.paths,path,move:clipboard.move});if(clipboard.move) clipboard=null;window.dispatchEvent(new Event('omnipulse-ssh-workspace-clipboard'));});
  const newItem = directory => setPrompt({kind:directory?'directory':'file',name:directory?'新文件夹':'new.txt'});
  const submit = () => act(async () => {
    if(prompt.kind==='delete') {
      for(const entry of chosen) await action('workspace_delete',{path:full(path,entry.name),recursive:true});
    } else if(prompt.kind==='rename') {
      await action('workspace_rename',{path:full(path,prompt.original),to:full(path,prompt.name)});
    } else {
      await action(prompt.kind==='directory'?'workspace_mkdir':'workspace_write',{path:full(path,prompt.name),content:'',expectedHash:'missing'});
    }
    setPrompt(null);
  });
  const context = (event,entry) => {event.preventDefault();event.stopPropagation();if(entry&&!selected.has(entry.name)) setSelected(new Set([entry.name]));setMenu({x:Math.min(event.clientX,window.innerWidth-195),y:Math.min(event.clientY,window.innerHeight-245),entry});};
  const buildAttachItems = (entry) => {
    const list = entry ? (selected.has(entry.name) && chosen.length > 0 ? chosen : [entry]) : chosen;
    return list.map((item) => ({ path: full(path, item.name), name: item.name, directory: !!item.directory, size: item.size || 0 }));
  };
  const sendToChat = (entry) => {
    const items = buildAttachItems(entry);
    if (!items.length) return;
    const prev = Array.isArray(window.__omnipulsePendingChatAttachments) ? window.__omnipulsePendingChatAttachments : [];
    window.__omnipulsePendingChatAttachments = [...prev, ...items];
    window.dispatchEvent(new CustomEvent('omnipulse-ssh-chat-attach', { detail: items }));
  };
  const startDrag = (event, entry) => {
    const items = buildAttachItems(entry);
    if (!items.length) return;
    window.__omnipulseWsDragItems = items;
    setDraggingNames(new Set(items.map((x) => x.name)));
    try {
      event.dataTransfer.setData(WS_DRAG_MIME, JSON.stringify(items));
      event.dataTransfer.setData('text/plain', items.map((x) => '/workspace/' + x.path).join('\n'));
      event.dataTransfer.effectAllowed = 'copyMove';
    } catch {}
  };
  const onListDragOver = (event) => {
    if (busy) return;
    const isWs = hasWorkspaceDrag(event.dataTransfer);
    const isFiles = !isWs && hasFileTransfer(event.dataTransfer);
    if (!isFiles) return;
    event.preventDefault();
    event.dataTransfer.dropEffect = 'copy';
    if (!drag) setDrag(true);
  };
  return <div className="fm-wrap workspace-file-manager" onDragEnter={onListDragOver} onDragOver={onListDragOver} onDragLeave={event=>{if(!event.currentTarget.contains(event.relatedTarget)){setDrag(false);setDropFolder(null);setDropParent(false);}}} onDrop={event=>drop(event,path)}>
    <div className="fm-toolbar">
      <button
        className={'btn btn-sm' + (dropParent ? ' drop-target' : '')}
        title={path ? '上一级（也可将文件拖到此处移到上级目录）' : '已是工作区根目录'}
        disabled={busy||!enabled||!path}
        onClick={()=>navigate(parentPath)}
        onDragOver={(event) => {
          if (!path || busy) return;
          if (hasWorkspaceDrag(event.dataTransfer) || hasFileTransfer(event.dataTransfer)) {
            event.preventDefault();
            event.stopPropagation();
            event.dataTransfer.dropEffect = hasWorkspaceDrag(event.dataTransfer) ? (event.altKey ? 'copy' : 'move') : 'copy';
            if (!dropParent) setDropParent(true);
          }
        }}
        onDragLeave={() => setDropParent(false)}
        onDrop={(event) => { if (path) drop(event, parentPath); }}
      >↑</button>
      <button className="btn btn-sm" disabled={busy||!enabled} onClick={()=>act(()=>load())}>刷新</button>
      <input className="fm-path" aria-label="工作区路径" value={input} title={config?.directory||''} disabled={busy||!enabled} onChange={event=>setInput(event.target.value)} onKeyDown={event=>{if(event.key==='Enter'){const target=input==='/workspace'?'':input.startsWith('/workspace/')?input.slice(11):input;if(target.startsWith('/')) setError('请输入 /workspace 内的路径');else navigate(target);}}}/>
      <button className="btn btn-sm" disabled={busy||!enabled} onClick={()=>onOpenTerminal(path)}>&gt;_ 终端</button>
      <button className="btn btn-sm" onClick={onConfigure}>⚙ 配置</button>
    </div>
    {!configLoaded ? <div className="workspace-file-empty"><span>📁</span><p>正在读取工作区配置…</p></div> : enabled ? <>
      <div className="fm-toolbar">
        <button className="btn btn-sm" disabled={busy} onClick={()=>newItem(true)}>＋ 文件夹</button>
        <button className="btn btn-sm" disabled={busy} onClick={()=>newItem(false)}>新建文本</button>
        <button className="btn btn-sm" disabled={busy} onClick={()=>uploadInput.current.click()}>上传文件</button>
        <button className="btn btn-sm" disabled={busy} onClick={uploadFolder}>上传文件夹</button>
        <input ref={uploadInput} type="file" multiple hidden aria-label="上传工作区文件" onChange={event=>{const selection=workspaceSelection(event.target.files);event.target.value='';upload(selection);}}/>
        <input ref={folderInput} type="file" multiple webkitdirectory="" directory="" hidden aria-label="上传工作区文件夹" onChange={event=>{const selection=workspaceSelection(event.target.files);event.target.value='';upload(selection);}}/>
        <button className="btn btn-sm" disabled={busy||!chosen.length} title="将选中文件附带到 AI 对话上下文" onClick={()=>sendToChat(null)}>💬 发给 AI</button>
        <button className="btn btn-sm" disabled={busy||!chosen.length} onClick={()=>copy(false)}>复制</button>
        <button className="btn btn-sm" disabled={busy||!chosen.length} onClick={()=>copy(true)}>剪切</button>
        <button className="btn btn-sm" disabled={busy||!clipboard||clipboard.directory!==config.directory} onClick={paste}>粘贴</button>
        <button className="btn btn-sm" disabled={busy||chosen.length!==1} onClick={()=>setPrompt({kind:'rename',original:chosen[0].name,name:chosen[0].name})}>重命名</button>
        <button className="btn btn-sm" disabled={busy||chosen.length!==1||chosen[0]?.directory} onClick={()=>download(chosen[0])}>下载</button>
        <button className="btn btn-sm danger" disabled={busy||!chosen.length} onClick={()=>setPrompt({kind:'delete'})}>删除</button>
      </div>
      {progress && <div className="fm-transfer-bar" role="status"><div className="fm-transfer-info"><span>{progress.native?'已上传':'上传'} {progress.count} 个文件</span>{progress.native?<span className="spinner-dot"/>:<><span className="fm-transfer-speed">{progress.percent}%</span><button className="btn btn-sm" onClick={()=>request.current?.abort()}>取消</button></>}</div>{!progress.native&&<div className="fm-transfer-track"><div className="fm-transfer-fill" style={{width:progress.percent+'%'}}/></div>}</div>}
      {prompt && <div className="workspace-file-prompt">{prompt.kind==='delete' ? <span>删除选中的 {chosen.length} 项及其中内容？</span> : <input aria-label="文件或文件夹名称" autoFocus value={prompt.name} onChange={event=>setPrompt({...prompt,name:event.target.value})} onKeyDown={event=>{if(event.key==='Enter') submit();if(event.key==='Escape') setPrompt(null);}}/>}<button className="btn btn-sm" disabled={busy} onClick={submit}>{prompt.kind==='delete'?'删除':'保存'}</button><button className="btn btn-sm" onClick={()=>setPrompt(null)}>取消</button></div>}
      {editing && <div className="workspace-editor"><div className="fm-editor-hdr"><strong>{editing.path}</strong><button className="btn btn-sm" disabled={busy} onClick={()=>act(async()=>{await action('workspace_write',{path:editing.path,content:editing.content,expectedHash:editing.sha256});setEditing(null);})}>保存文件</button><button className="btn btn-sm" onClick={()=>setEditing(null)}>取消</button></div><textarea aria-label="工作区文件内容" value={editing.content} onChange={event=>setEditing({...editing,content:event.target.value})}/></div>}
      <div ref={listRef} className={'fm-list'+(drag?' drag':'')+(navTarget!==null?' fm-navigating':'')+(busy&&navTarget===null?' fm-refreshing':'')} onContextMenu={event=>context(event,null)} onDragEnter={onListDragOver} onDragOver={onListDragOver} onDragLeave={event=>{if(!event.currentTarget.contains(event.relatedTarget)){setDrag(false);setDropFolder(null);}}} onDrop={event=>drop(event,path)}>
        <div className="fm-row fm-head">
          {[['name','名称','fm-name'],['size','大小','fm-size'],['mtime','修改时间','fm-time']].map(([key,label,style])=><span key={key} className={style+' fm-sortable'} onClick={()=>setSort({key,descending:sort.key===key?!sort.descending:false})}>{label} {sort.key===key&&(sort.descending?'▼':'▲')}</span>)}
          {(busy || navTarget !== null) && !progress && <div className="fm-progress-bar" aria-hidden="true" />}
        </div>
        {navTarget !== null ? (
          <div className="fm-nav-loading" role="status" aria-live="polite">
            <div className="fm-skeleton-list" aria-hidden="true">
              {SKELETON_WIDTHS.map((w, idx) => (
                <div key={idx} className="fm-row fm-skeleton-row">
                  <span className="fm-name">
                    <span className="fm-skel fm-skel-icon" />
                    <span className="fm-skel fm-skel-name" style={{ width: w, animationDelay: `${idx * 70}ms` }} />
                  </span>
                  <span className="fm-size"><span className="fm-skel fm-skel-size" style={{ animationDelay: `${idx * 70}ms` }} /></span>
                  <span className="fm-time"><span className="fm-skel fm-skel-time" style={{ animationDelay: `${idx * 70}ms` }} /></span>
                </div>
              ))}
            </div>
            <div className="fm-nav-pill">
              <span className="spinner-dot" />
              <span className="fm-nav-pill-text">正在打开 {navTarget ? navTarget.split('/').pop() : '/workspace'}…</span>
            </div>
          </div>
        ) : (
          <>
            {!busy&&!entries.length && <div className="fm-empty">空目录，可直接从电脑拖入文件/文件夹上传</div>}
            {sorted.map(entry=>{
          const isDropTarget = entry.directory && dropFolder === entry.name;
          const isDragging = draggingNames.has(entry.name);
          return <div key={entry.name} data-name={entry.name} className={'fm-row'+(selected.has(entry.name)?' on':'')+(isDropTarget?' drop-target':'')+(isDragging?' dragging':'')} tabIndex={0} draggable={!mobile}
            onDragStart={event=>{if(!mobile) startDrag(event,entry);}}
            onDragEnd={()=>{window.__omnipulseWsDragItems=null;setDrag(false);setDropFolder(null);setDropParent(false);setDraggingNames(new Set());}}
            onDragOver={event=>{
              if (busy) return;
              const isWs = hasWorkspaceDrag(event.dataTransfer);
              const isFiles = !isWs && hasFileTransfer(event.dataTransfer);
              if (!isWs && !isFiles) return;
              if (entry.directory) {
                if (isWs && draggingNames.has(entry.name)) return;
                event.preventDefault();
                event.stopPropagation();
                event.dataTransfer.dropEffect = isWs ? (event.altKey ? 'copy' : 'move') : 'copy';
                if (dropFolder !== entry.name) setDropFolder(entry.name);
                if (isFiles && !drag) setDrag(true);
              } else if (isFiles) {
                event.preventDefault();
                event.dataTransfer.dropEffect = 'copy';
                if (dropFolder) setDropFolder(null);
                if (!drag) setDrag(true);
              }
            }}
            onDragLeave={event=>{if(entry.directory&&!event.currentTarget.contains(event.relatedTarget)&&dropFolder===entry.name) setDropFolder(null);}}
            onClick={event=>{
              const now = Date.now();
              if (!event.ctrlKey && !event.metaKey && lastTapRef.current.name === entry.name && (now - lastTapRef.current.at) <= DBL_TAP_MS) {
                lastTapRef.current = { name: '', at: 0 };
                suppressDblUntilRef.current = now + 500;
                entry.directory ? navigate(full(path, entry.name)) : read(entry);
                return;
              }
              lastTapRef.current = { name: entry.name, at: now };
              setSelected(previous=>{const next=event.ctrlKey||event.metaKey?new Set(previous):new Set();next.has(entry.name)&& (event.ctrlKey||event.metaKey) ? next.delete(entry.name) : next.add(entry.name);return next;});
            }}
            onDoubleClick={()=>{
              const now = Date.now();
              if (now < suppressDblUntilRef.current) return;
              lastTapRef.current = { name: '', at: 0 };
              suppressDblUntilRef.current = now + 500;
              entry.directory?navigate(full(path,entry.name)):read(entry);
            }} onKeyDown={event=>{if(event.key==='Enter') entry.directory?navigate(full(path,entry.name)):read(entry);}}
            onContextMenu={event=>{lastTapRef.current={name:'',at:0};context(event,entry);}}
            onDrop={event=>drop(event,entry.directory?full(path,entry.name):path)}>
            <span className="fm-name" title={entry.name + '（可拖进子目录移动、拖到 AI 对话作为上下文）'}>
              <span className="ws-row-label">{entry.directory?'📁':'📄'} {entry.name}</span>
              <button type="button" className="ws-row-ai-btn" title="附带到 AI 对话上下文" aria-label={'发送到 AI 对话：'+entry.name} onMouseDown={e=>e.stopPropagation()} onClick={e=>{e.stopPropagation();sendToChat(entry);}}>💬</button>
            </span>
            <span className="fm-size">{size(entry)}</span>
            <span className="fm-time">{time(entry.mtime)}</span>
          </div>;
        })}
          </>
        )}
        {drag && <div className="ws-drop-banner">松开上传到 {dropFolder ? '/workspace/' + full(path, dropFolder) : input}</div>}
      </div>
      <div className="workspace-file-status"><span>{entries.length} 项{selected.size?'，已选 '+selected.size+' 项':''} · 支持拖入上传、拖入文件夹移动、拖到 AI 对话</span><span title={config.directory}>{config.directory}</span></div>
    </> : <div className="workspace-file-empty"><span>📁</span><p>工作区未启用，请先配置目录并启用工作区</p><button className="btn primary" onClick={onConfigure}>⚙ 前往配置</button></div>}
    {error && <div className="fm-err" role="alert">{error}<button className="btn btn-sm" onClick={()=>act(()=>load())}>重试</button></div>}
    {menu && <div className="fm-menu" style={{left:menu.x,top:menu.y}} onMouseDown={event=>event.stopPropagation()}>
      {menu.entry && <button className="fm-menu-item" onClick={()=>{const entry=menu.entry;setMenu(null);sendToChat(entry);}}>💬 发送到 AI 对话</button>}
      <button className="fm-menu-item" onClick={()=>{const target=menu.entry?.directory?full(path,menu.entry.name):path;setMenu(null);onOpenTerminal(target);}}>在此处打开终端</button>
      {menu.entry && <button className="fm-menu-item" onClick={()=>{const entry=menu.entry;setMenu(null);entry.directory?navigate(full(path,entry.name)):read(entry);}}>打开</button>}
      <button className="fm-menu-item" onClick={()=>{setMenu(null);uploadFolder();}}>上传文件夹</button>
      <button className="fm-menu-item" onClick={()=>{setMenu(null);newItem(true);}}>新建文件夹</button>
      <button className="fm-menu-item" onClick={()=>{setMenu(null);onConfigure();}}>⚙ 配置</button>
    </div>}
  </div>;
}
