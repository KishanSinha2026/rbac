import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { flexRender, getCoreRowModel, getFilteredRowModel, getPaginationRowModel, getSortedRowModel, useReactTable, type ColumnDef, type SortingState } from '@tanstack/react-table'
import { zodResolver } from '@hookform/resolvers/zod'
import { useForm } from 'react-hook-form'
import { z } from 'zod'
import { ArrowDown, ArrowUp, ArrowUpDown, Check, ChevronLeft, ChevronRight, CircleHelp, Filter, Lock, Plus, RefreshCw, Search, Sliders, Trash2 } from 'lucide-react'
import type { EntityKind, RecordItem } from '../../lib/types'
import { api } from '../../lib/api'
import { auth } from '../../lib/auth'
import { prettyDate } from '../../lib/utils'
import { Badge, Button, Dialog, EmptyState, ErrorState, Field, Loading, PageHeading, statusTone } from '../../components/ui'
import { SearchableSelect } from '../../components/SearchableSelect'
import { useUI } from '../../app/store'
import { catalogConfig, providerTypes } from './config'
import { GroupDetailPanel, UserDetailPanel } from './IdentityDetailModal'
import { PolicyBuilderFields, PolicyImportDialog } from './PolicyBuilderAndImport'
import { AccessModelImportDialog } from './AccessModelImportDialog'
import { HelpTip } from '../../components/HelpTip'

const schema=z.object({ name:z.string().trim().min(2,'Enter at least 2 characters'), description:z.string().trim().min(3,'Enter a description'), type:z.string().min(1,'Choose a type'), status:z.enum(['Active','Draft','Paused','Error','Invited']), detail:z.string().optional(), owner:z.string().optional(), url:z.string().optional(), protocol:z.string().optional(), sync:z.string().optional(), mapping:z.string().optional(), policyAction:z.string().optional(), policyRole:z.string().optional(), policyGroup:z.string().optional(), actions:z.string().optional(), scopeKey:z.string().optional(), condition:z.string().optional(), effect:z.string().optional(), priority:z.string().optional(), unconditional:z.string().optional(), allowWithoutRole:z.string().optional(), clientId:z.string().optional(), clientSecret:z.string().optional(), environment:z.string().optional(), backendBaseUrl:z.string().optional(), backendFramework:z.string().optional(), integrationMethod:z.string().optional(), healthCheckEndpoint:z.string().optional() })
type FormValues=z.infer<typeof schema>
const typeOptions: Partial<Record<EntityKind,string[]>>={ applications:['Internal','Customer-facing','Partner'], 'identity-providers':providerTypes, users:['Human','Service'], groups:['Managed','Synced','Default'], roles:['Custom','Default','System'], permissions:['Resource action'], resources:['API resource','UI resource','Data resource'], scopes:['Built-in','Custom','System'], policies:['Conditional','Unconditional','Scope','Time-based','System'] }
const fieldPlaceholder: Partial<Record<EntityKind,string>>={ applications:'Application name', 'identity-providers':'Provider name', users:'Full name', groups:'Group name', roles:'Role name', permissions:'resource:action', resources:'Resource name', scopes:'Scope name', policies:'Policy name' }

export function CatalogPage({ kind }: { kind:EntityKind }) {
  const config=catalogConfig[kind], { appId,showToast }=useUI(), qc=useQueryClient()
  const modeQ=useQuery({queryKey:['identity-mode'],queryFn:api.identityMode,enabled:auth.live})
  const showKeycloak=auth.live&&modeQ.data?.isOnPremises===false
  const keycloakInventory=kind==='identity-providers'&&showKeycloak
  const scoped=kind==='applications'||kind==='identity-providers'?undefined:(appId||'primary')
  const [serverPage,setServerPage]=useState(1)
  const serverPageSize=50
  const [search,setSearch]=useState(''), [statusFilter,setStatusFilter]=useState('All statuses'), [typeFilter,setTypeFilter]=useState('All types'), [sourceFilter,setSourceFilter]=useState('All sources'), [sorting,setSorting]=useState<SortingState>([]), [selection,setSelection]=useState<Record<string,boolean>>({}), [wizardStep,setWizardStep]=useState(0), [selectedActions,setSelectedActions]=useState<string[]>([]), [syncing,setSyncing]=useState(false), [targetAppId,setTargetAppId]=useState(appId)
  const pageQuery=useQuery({queryKey:['records',kind,scoped,serverPage,search,statusFilter],queryFn:()=>api.listPage(kind,{appId:scoped,page:serverPage,pageSize:serverPageSize,search:search||undefined,status:statusFilter!=='All statuses'?statusFilter:undefined})})
  const query={...pageQuery,data:pageQuery.data?.items}
  const serverTotal=pageQuery.data?.total??(pageQuery.data?.items?.length||0)
  const resources=useQuery({queryKey:['records','resources',scoped],queryFn:()=>api.list('resources',scoped),enabled:kind==='roles'||kind==='permissions'||kind==='policies'})
  const [open,setOpen]=useState(false), [editing,setEditing]=useState<RecordItem|null>(null), [deleting,setDeleting]=useState<RecordItem|null>(null), [detail,setDetail]=useState<RecordItem|null>(null)
  const [importOpen,setImportOpen]=useState(false), [policyImportMode,setPolicyImportMode]=useState<'single'|'bulk'|null>(null), [modelImportOpen,setModelImportOpen]=useState(false), [selectedGroupIds,setSelectedGroupIds]=useState<string[]>([]), [importRoleId,setImportRoleId]=useState('')
  const keycloakGroups=useQuery({queryKey:['keycloak-groups',appId],queryFn:()=>api.availableKeycloakGroups(appId),enabled:kind==='groups'&&showKeycloak&&appId!=='global'&&importOpen})
  const form=useForm<FormValues>({resolver:zodResolver(schema),defaultValues:{name:'',description:'',type:typeOptions[kind]?.[0]||'Custom',status:'Active',detail:'',owner:'',url:'',protocol:'OIDC',sync:'Manual',mapping:'',policyAction:'',policyRole:'',policyGroup:'',actions:'',scopeKey:'',condition:'',effect:'Deny',priority:'100',unconditional:'true',allowWithoutRole:'false',clientId:'',clientSecret:'',environment:'Development',backendBaseUrl:'',backendFramework:'',integrationMethod:'',healthCheckEndpoint:''}})
  const invalidate=()=>qc.invalidateQueries({queryKey:['records',kind]})
  const save=useMutation({mutationFn:(value:Partial<RecordItem>)=>editing?api.update(kind,editing.id,value,editing.appId):api.create(kind,value),onSuccess:()=>{invalidate();setOpen(false);setEditing(null);setWizardStep(0);showToast(kind==='identity-providers'?'Identity provider saved':`${config.singular[0].toUpperCase()+config.singular.slice(1)} ${editing?'updated':'created'} successfully`)},onError:(error:Error)=>showToast(error.message)})
  const remove=useMutation({mutationFn:(item:RecordItem)=>api.remove(kind,item.id,item.appId),onSuccess:()=>{invalidate();setDeleting(null);setSelection({});showToast(`${config.singular[0].toUpperCase()+config.singular.slice(1)} deleted`)},onError:(error:Error)=>showToast(error.message)})
  const bulk=useMutation({mutationFn:async(ids:string[])=>{await Promise.all(ids.map(id=>{const item=query.data?.find(record=>record.id===id);return api.update(kind,id,{status:'Paused'},item?.appId)}))},onSuccess:()=>{invalidate();setSelection({});showToast('Selected records paused')},onError:(error:Error)=>showToast(error.message)})
  const importGroups=useMutation({mutationFn:()=>api.importKeycloakGroups(appId,selectedGroupIds,importRoleId),onSuccess:(result)=>{qc.invalidateQueries({queryKey:['records','groups']});qc.invalidateQueries({queryKey:['records','users']});qc.invalidateQueries({queryKey:['keycloak-groups',appId]});setImportOpen(false);setSelectedGroupIds([]);showToast(result.users?`Imported ${result.groups} groups and ${result.users} users`:`Imported ${result.groups} groups; add members in Keycloak to import users`)},onError:(error:Error)=>showToast(error.message)})
  function launch(item?:RecordItem) { setEditing(item||null);setTargetAppId('primary');setSelectedActions(item?.tags||[]);setWizardStep(0);form.reset({name:item?.name||'',description:item?.description||'',type:item?.type||typeOptions[kind]?.[0]||'Custom',status:item?.status||'Active',detail:item?.detail||'',owner:item?.owner||'',url:item?.config?.url||'',protocol:item?.config?.protocol||'OIDC',sync:item?.config?.sync||'Manual',mapping:item?.config?.mapping||'',policyAction:item?.config?.action||'',policyRole:item?.config?.role||'',policyGroup:item?.config?.group||'',actions:item?.tags?.join(', ')||'',scopeKey:item?.config?.scopeKey||'',condition:item?.detail||'',effect:item?.config?.effect||'Deny',priority:item?.config?.priority||'100',unconditional:item?.config?.unconditional||(item?'false':'true'),allowWithoutRole:item?.config?.allowWithoutRole||'false',clientId:item?.config?.clientId||'',clientSecret:'',environment:item?.config?.environment||'Development',backendBaseUrl:item?.config?.backendBaseUrl||'',backendFramework:item?.config?.backendFramework||'',integrationMethod:item?.config?.integrationMethod||'',healthCheckEndpoint:item?.config?.healthCheckEndpoint||''});setOpen(true) }
  function validateApplicationFields(values:FormValues) {
    form.clearErrors(['url','backendBaseUrl','backendFramework','integrationMethod','healthCheckEndpoint'])
    let valid=true
    function validUrl(value:string){try{const parsed=new URL(value);return ['http:','https:'].includes(parsed.protocol)&&!!parsed.hostname&&!parsed.username&&!parsed.password&&!parsed.hash}catch{return false}}
    if(values.url?.trim()&&!validUrl(values.url)){form.setError('url',{message:'Enter an absolute HTTP(S) URL'});valid=false}
    if(!values.backendBaseUrl?.trim()||!validUrl(values.backendBaseUrl)){form.setError('backendBaseUrl',{message:'Enter an absolute backend HTTP(S) URL'});valid=false}
    else if(values.environment==='Production'&&!values.backendBaseUrl.startsWith('https://')){form.setError('backendBaseUrl',{message:'Production backend URLs must use HTTPS'});valid=false}
    if(!values.backendFramework?.trim()||values.backendFramework.trim().length<2){form.setError('backendFramework',{message:'Enter the backend framework'});valid=false}
    if(!['Middleware','Gateway'].includes(values.integrationMethod||'')){form.setError('integrationMethod',{message:'Choose an integration method'});valid=false}
    if(values.healthCheckEndpoint&&(!values.healthCheckEndpoint.startsWith('/')||values.healthCheckEndpoint.startsWith('//')||values.healthCheckEndpoint.split('/').includes('..'))){form.setError('healthCheckEndpoint',{message:'Use a relative path starting with /'});valid=false}
    return valid
  }
  function submit(values:FormValues) {
    if(kind==='applications'&&!validateApplicationFields(values))return
    if(kind==='permissions'){
      const chosenRes=resources.data?.find(r=>r.name===values.mapping)
      const supported=chosenRes?.tags||[]
      if(!chosenRes){form.setError('mapping',{message:'Select an existing resource'});return}
      if(!values.detail||!supported.includes(values.detail)){form.setError('detail',{message:`Choose an action supported by ${chosenRes.name}`});return}
    }
    if(kind==='identity-providers'){
      if(!values.url?.trim()){form.setError('url',{message:'Issuer URL is required'});return}
      if(!values.clientId?.trim()){form.setError('clientId',{message:'Client ID is required'});return}
      if(!editing&&!values.clientSecret?.trim()){form.setError('clientSecret',{message:'Client secret is required'});return}
    }
    const tags=kind==='resources'?values.actions?.split(',').map(s=>s.trim()).filter(Boolean):kind==='roles'?selectedActions:undefined
    let recordConfig:Record<string,string>
    if(kind==='applications')recordConfig={url:values.url?.trim()||'',clientId:values.clientId?.trim()||'',environment:values.environment||'Development',backendBaseUrl:values.backendBaseUrl?.trim()||'',backendFramework:values.backendFramework?.trim()||'',integrationMethod:values.integrationMethod||'',healthCheckEndpoint:values.healthCheckEndpoint?.trim()||''}
    else recordConfig={url:values.url||'',protocol:values.protocol||'',sync:values.sync||'',mapping:values.mapping||'',action:values.policyAction||'',role:values.policyRole||'',group:values.policyGroup||'',scopeKey:values.scopeKey||'',effect:values.effect||'Deny',priority:values.priority||'100',unconditional:values.unconditional||'false',allowWithoutRole:values.allowWithoutRole||'false',clientId:values.clientId||'',clientSecret:values.clientSecret||'',environment:values.environment||''}
    save.mutate({name:values.name,description:values.description,type:values.type,status:values.status,appId:scoped||(appId&&appId!=='global'?appId:'primary'),detail:kind==='policies'?values.condition:values.detail,owner:values.owner,tags,config:recordConfig})
  }
  async function syncDirectory(){if(targetAppId==='global'){showToast('Select an application workspace');return}if(!auth.live){showToast('Directory sync requires a connected backend');return}setSyncing(true);try{const result=await api.syncDirectory(targetAppId);showToast(`Directory sync completed · ${result.imported} records imported`);invalidate()}catch(error){showToast(error instanceof Error?error.message:'Directory sync failed')}finally{setSyncing(false)}}
  async function syncCurrentDirectory(scope: 'all' | 'users' | 'groups' = kind === 'groups' ? 'groups' : kind === 'users' ? 'users' : 'all'){setSyncing(true);try{const result=await api.syncDirectory(appId&&appId!=='global'?appId:'primary',{source:'auto',scope,incremental:false,reconcileDeleted:true});if(scope==='groups'){qc.invalidateQueries({queryKey:['records','groups']});showToast(`Groups sync completed · ${result.groups??0} groups`)}else if(scope==='users'){qc.invalidateQueries({queryKey:['records','users']});showToast(`Users sync completed · ${result.users??0} users`)}else{qc.invalidateQueries({queryKey:['records','groups']});qc.invalidateQueries({queryKey:['records','users']});showToast(`${showKeycloak?'Keycloak':'Directory'} sync completed · ${result.users??0} users, ${result.groups??0} groups`)};qc.invalidateQueries({queryKey:['setup-status']})}catch(error){showToast(error instanceof Error?error.message:'Directory sync failed')}finally{setSyncing(false)}}
  async function syncKeycloakRoles(){setSyncing(true);try{const result=await api.syncRoles();qc.invalidateQueries({queryKey:['records','roles']});qc.invalidateQueries({queryKey:['setup-status']});showToast(`Keycloak roles synced · ${result.created} new, ${result.skipped} existing`)}catch(error){showToast(error instanceof Error?error.message:'Role sync failed')}finally{setSyncing(false)}}
  const isLockedSystem = (item: RecordItem) => ['roles', 'scopes', 'policies'].includes(kind) && ['System', 'Built-in'].includes(item.type || '')
  const sourceOptions = useMemo(() => {
    const s = new Set<string>()
    for (const item of query.data || []) {
      const label = item.config?.identitySource || item.config?.groupSourceType
      if (label) s.add(label)
    }
    return ['All sources', ...Array.from(s).sort()]
  }, [query.data])
  const filtered=useMemo(()=>query.data?.filter(item=>{
    if(statusFilter!=='All statuses'&&item.status!==statusFilter)return false
    if(kind==='roles'&&typeFilter!=='All types'&&(item.type||'Custom')!==typeFilter)return false
    if((kind==='users'||kind==='groups')&&sourceFilter!=='All sources'){
      const src=item.config?.identitySource||item.config?.groupSourceType||'Manual'
      if(src!==sourceFilter)return false
    }
    return true
  })||[],[query.data,statusFilter,typeFilter,sourceFilter,kind])
  const splitList = (raw?: string) => (raw || '').split(',').map(s => s.trim()).filter(Boolean)
  const columns=useMemo<ColumnDef<RecordItem>[]>(()=>[
    {id:'select',header:({table})=><input type="checkbox" aria-label="Select all rows" checked={table.getIsAllPageRowsSelected()} onChange={table.getToggleAllPageRowsSelectedHandler()} className="accent-blue-600"/>,cell:({row})=><input type="checkbox" aria-label={`Select ${row.original.name}`} checked={row.getIsSelected()} disabled={isLockedSystem(row.original)} onChange={row.getToggleSelectedHandler()} className="accent-blue-600 disabled:opacity-40"/>,enableSorting:false},
    {accessorKey:'name',header:config.columns[0],cell:({row})=><button className="text-left" onClick={()=>setDetail(row.original)}><span className="block font-semibold text-slate-800 hover:text-blue-600 dark:text-slate-100">{row.original.name}</span><span className="mt-0.5 block max-w-[340px] truncate text-xs muted">{row.original.description}</span></button>},
    {accessorKey:'type',header:config.columns[1],cell:({row})=><span className="inline-flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-300">{isLockedSystem(row.original)&&<Lock size={12} className="text-amber-500"/>}{row.original.type||'—'}</span>},
    {accessorKey:'status',header:'Status',cell:({row})=><Badge tone={statusTone(row.original.status)}><span className="h-1.5 w-1.5 rounded-full bg-current"/>{row.original.status}</Badge>},
    {accessorKey:'count',header:config.columns[2],cell:({row})=>kind==='applications'?<code className="text-xs">{row.original.id.slice(0,8)}</code>:<span className="tabular-nums text-xs">{row.original.count??'—'}</span>},
    ...(kind==='roles'?[
      {id:'allowedScopes',header:'Allowed scopes',cell:({row}:{row:{original:RecordItem}})=>{const mode=row.original.config?.scopeAccessMode||'legacy';const sc=splitList(row.original.config?.allowedScopes);if(mode==='none')return <Badge tone="danger">No Access</Badge>;if(mode==='global'||(mode==='legacy'&&!sc.length))return <Badge tone="success">Global</Badge>;return sc.length?<div className="flex flex-wrap gap-1">{sc.map(s=><Badge key={s} tone="info">{s}</Badge>)}</div>:<Badge tone="danger">None selected</Badge>},enableSorting:false},
      {id:'permCount',header:'Permissions',cell:({row}:{row:{original:RecordItem}})=><span className="tabular-nums text-xs">{row.original.config?.permissionCount??row.original.tags?.length??0}</span>,enableSorting:false},
      {id:'userCount',header:'Users',cell:({row}:{row:{original:RecordItem}})=><span className="tabular-nums text-xs">{row.original.config?.userCount??'—'}</span>,enableSorting:false},
      {id:'groupCount',header:'Groups',cell:({row}:{row:{original:RecordItem}})=><span className="tabular-nums text-xs">{row.original.config?.groupCount??'—'}</span>,enableSorting:false},
    ]:[]),
    ...(kind==='groups'?[
      {id:'groupSource',header:'Source type',cell:({row}:{row:{original:RecordItem}})=><Badge tone={row.original.config?.groupSourceType==='System'?'warning':row.original.config?.groupSourceType==='External directory'?'info':'neutral'}>{row.original.config?.groupSourceType||'Manual'}</Badge>,enableSorting:false},
      {id:'mappedRoles',header:'Assigned roles',cell:({row}:{row:{original:RecordItem}})=>{const roles=splitList(row.original.config?.mappedRoles);return roles.length?<div className="flex flex-wrap gap-1">{roles.map(r=><Badge key={r} tone="info">{r}</Badge>)}</div>:<span className="text-xs muted">Unmapped</span>},enableSorting:false},
    ]:[]),
    ...(kind==='users'?[
      {id:'identitySource',header:'Identity source',cell:({row}:{row:{original:RecordItem}})=><Badge tone={row.original.config?.externalSource?'info':'neutral'}>{row.original.config?.identitySource||'Manual'}</Badge>,enableSorting:false},
      {id:'memberGroups',header:'Groups',cell:({row}:{row:{original:RecordItem}})=>{const grps=splitList(row.original.config?.memberGroups);return grps.length?<div className="flex flex-wrap gap-1">{grps.map(g=><Badge key={g} tone="info">{g}</Badge>)}</div>:<span className="text-xs muted">None</span>},enableSorting:false},
      {id:'assignedRoles',header:'Assigned roles',cell:({row}:{row:{original:RecordItem}})=>{const rs=splitList(row.original.config?.assignedRoles);return rs.length?<div className="flex flex-wrap gap-1">{rs.map(r=><Badge key={r} tone="success">{r}</Badge>)}</div>:<span className="text-xs muted">None</span>},enableSorting:false},
    ]:[]),
    {accessorKey:'updatedAt',header:'Updated',cell:({row})=><span className="whitespace-nowrap text-xs muted">{row.original.updatedAt?prettyDate(row.original.updatedAt):'—'}</span>},
    {id:'actions',header:'',cell:({row})=><div className="flex items-center justify-end gap-1.5">{kind==='roles'&&<Link to={`/role-settings?roleId=${encodeURIComponent(row.original.id)}`} className="inline-flex items-center gap-1 rounded px-2 py-1 text-xs font-semibold text-blue-600 hover:bg-blue-50 dark:hover:bg-blue-500/10"><Sliders size={12}/>Settings</Link>}{keycloakInventory?<Button variant="ghost" size="sm" onClick={()=>setDetail(row.original)}>View</Button>:isLockedSystem(row.original)?<><Badge tone="warning"><Lock size={11}/>Locked</Badge><Button variant="ghost" size="sm" onClick={()=>setDetail(row.original)}>View</Button></>:<><Button variant="ghost" size="sm" onClick={()=>launch(row.original)}>Edit</Button><Button variant="ghost" size="icon" aria-label={`Delete ${row.original.name}`} onClick={()=>setDeleting(row.original)}><Trash2 size={15}/></Button></>}</div>,enableSorting:false},
  ],[config.columns,kind,keycloakInventory])
  const table=useReactTable({data:filtered,columns,state:{globalFilter:search,sorting,rowSelection:selection},onGlobalFilterChange:setSearch,onSortingChange:setSorting,onRowSelectionChange:setSelection,getCoreRowModel:getCoreRowModel(),getFilteredRowModel:getFilteredRowModel(),getSortedRowModel:getSortedRowModel(),getPaginationRowModel:getPaginationRowModel(),enableRowSelection:(row)=>!isLockedSystem(row.original),initialState:{pagination:{pageSize:8}}})
  const active=query.data?.filter(item=>item.status==='Active').length||0
  const selectedIds=table.getSelectedRowModel().rows.map(row=>row.original.id)
  const helpByKind: Partial<Record<EntityKind, { title: string; text: string; steps: string[]; example: string; tip?: string }>> = {
    resources: {
      title: 'Resources',
      text: 'Define the API/data objects your application protects using singular snake_case names.',
      steps: ['Click Create resource or Bulk Import JSON.', 'Pick allowed actions (Read, Write, or both).', 'Saving auto-creates resource:action permissions for every selected action.'],
      example: '{\n  "resources": [\n    { "name": "dashboard", "actions": ["read", "write"] },\n    { "name": "sql_pair",  "actions": ["read", "write"] }\n  ]\n}',
      tip: 'Use singular nouns like dashboard or connector, not get_dashboards.',
    },
    permissions: {
      title: 'Permissions',
      text: 'Atomic resource:action grants bound to roles. Format is always lowercase <resource>:<action>.',
      steps: ['Create permissions via Resources or click Bulk Import JSON.', 'Verify each permission links to an active Resource + Action pair.', 'Assign permissions to roles on the Roles page.'],
      example: 'dashboard:read\ndashboard:write\nsql_pair:approve',
      tip: 'Permissions with assignable=false cannot be added to custom roles.',
    },
    roles: {
      title: 'Roles',
      text: 'Group permissions into reusable roles assigned to users or groups globally or within a scope.',
      steps: ['Click Create role or Bulk Import JSON to load multiple roles at once.', 'Select the permissions granted by this role.', 'Open Settings to restrict allowed scopes or require expiration dates.'],
      example: '{\n  "roles": [{\n    "name": "data_steward",\n    "permissions": ["dashboard:read", "sql_pair:approve"]\n  }]\n}',
      tip: 'Roles with active assignments cannot be deleted until users/groups are reassigned.',
    },
    policies: {
      title: 'Access policies',
      text: 'Conditional Allow/Deny rules evaluated alongside role grants with strict deny-overrides precedence.',
      steps: ['Click Create policy for the visual builder.', 'Use Import Single or Bulk Import for JSON rules.', 'Lower priority number evaluates first; any matching Deny always wins.'],
      example: '{\n  "name": "Block non-EU exports",\n  "effect": "Deny",\n  "priority": 10,\n  "resource": "dashboard",\n  "action": "write",\n  "condition": "user.region != resource.region"\n}',
      tip: 'Client-supplied attributes can never override trusted user, resource, scope, or time values.',
    },
    users: {
      title: 'Users',
      text: 'Manage user identities, inspect effective roles/groups, and revoke access immediately.',
      steps: ['Users enter via SSO login, invitations, directory sync, or SCIM.', 'Click a user row to view assignments, groups, and revocation status.', 'Revoking a user invalidates cached ALLOW decisions immediately.'],
      example: 'User: alice@company.com\nRole: project_owner\nScope: proj-12\nValid: 2027-01-01 → 2027-06-30',
      tip: 'Revoked users cannot regain access through SCIM reactivation or re-login.',
    },
    groups: {
      title: 'Groups',
      text: 'Map directory groups to roles so membership changes automatically grant or remove access.',
      steps: ['Create a local group or sync from your directory.', 'Map a role globally or at a specific scope instance.', 'Removing someone from the group revokes inherited access on the next request.'],
      example: 'Group: finance-analysts\nRole: dashboard_viewer\nScope: org-3',
      tip: 'Deleted or paused groups immediately stop granting permissions.',
    },
  }
  const kindHelp = helpByKind[kind]
  const pageAction=<div className="flex flex-wrap items-center gap-2">{kindHelp&&<HelpTip title={kindHelp.title} text={kindHelp.text} steps={kindHelp.steps} example={kindHelp.example} tip={kindHelp.tip}/>}{keycloakInventory?<Button onClick={()=>query.refetch()}><RefreshCw size={16}/>Refresh from Keycloak</Button>:kind==='policies'?<><Button size="sm" variant="secondary" onClick={()=>setPolicyImportMode('single')}>Import Single</Button><Button size="sm" variant="secondary" onClick={()=>setPolicyImportMode('bulk')}>Bulk Import</Button><Button variant="primary" onClick={()=>launch()}><Plus size={16}/>{config.createLabel}</Button></>:kind==='groups'&&auth.live?<>{showKeycloak?<><Button size="sm" onClick={()=>{setSelectedGroupIds([]);setImportRoleId('');setImportOpen(true)}}>Import Keycloak groups</Button><Button size="sm" onClick={()=>syncCurrentDirectory('groups')} disabled={syncing}><RefreshCw size={15} className={syncing?'animate-spin':''}/>{syncing?'Syncing...':'Sync groups'}</Button></>:<Button size="sm" onClick={()=>syncCurrentDirectory('groups')} disabled={syncing}><RefreshCw size={15} className={syncing?'animate-spin':''}/>{syncing?'Syncing...':'Sync groups'}</Button>}<Button variant="primary" onClick={()=>launch()}><Plus size={16}/>{config.createLabel}</Button></>:kind==='users'&&auth.live?<><Button onClick={()=>syncCurrentDirectory('users')} disabled={syncing}><RefreshCw size={15} className={syncing?'animate-spin':''}/>{syncing?'Syncing...':'Sync users'}</Button><Button variant="primary" onClick={()=>launch()}><Plus size={16}/>{config.createLabel}</Button></>:kind==='roles'?<><Button size="sm" variant="secondary" onClick={()=>setModelImportOpen(true)}>Bulk Import JSON</Button>{showKeycloak&&<Button size="sm" onClick={syncKeycloakRoles} disabled={syncing}><RefreshCw size={15} className={syncing?'animate-spin':''}/>{syncing?'Syncing...':'Sync Keycloak Roles'}</Button>}<Button variant="primary" onClick={()=>launch()}><Plus size={16}/>{config.createLabel}</Button></>:(kind==='permissions'||kind==='resources')?<><Button size="sm" variant="secondary" onClick={()=>setModelImportOpen(true)}>Bulk Import JSON</Button><Button variant="primary" onClick={()=>launch()}><Plus size={16}/>{config.createLabel}</Button></>:<Button variant="primary" onClick={()=>launch()}><Plus size={16}/>{config.createLabel}</Button>}</div>
  return <><PageHeading eyebrow="Single-application access control" title={config.title} description={config.description} action={pageAction}/>
    {(kind==='users'||kind==='groups')&&<div className="mb-4 flex gap-2 border-b border-slate-200 dark:border-slate-700"><Link to="/users" className={`border-b-2 px-4 py-2 text-xs font-semibold transition ${kind==='users'?'border-blue-600 text-blue-600':'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'}`}>Users</Link><Link to="/groups" className={`border-b-2 px-4 py-2 text-xs font-semibold transition ${kind==='groups'?'border-blue-600 text-blue-600':'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'}`}>Groups</Link></div>}
    <div className="mb-5 grid gap-3 sm:grid-cols-3"><div className="surface rounded-lg px-5 py-4"><p className="section-title">Total {config.title.toLowerCase()}</p><p className="mt-2 text-2xl font-bold tabular-nums text-slate-900 dark:text-white">{pageQuery.data?serverTotal:'—'}</p></div><div className="surface rounded-lg px-5 py-4"><p className="section-title">Active (page)</p><p className="mt-2 text-2xl font-bold tabular-nums text-slate-900 dark:text-white">{active}</p></div><div className="surface flex items-center gap-3 rounded-lg px-5 py-4"><div className="rounded-lg bg-blue-50 p-2 text-blue-600 dark:bg-blue-500/10"><CircleHelp size={20}/></div><p className="text-xs leading-5 muted">{config.insight}</p></div></div>
    <div className="surface overflow-hidden rounded-lg"><div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3 dark:border-slate-700"><div className="flex flex-wrap items-center gap-2"><div className="relative"><Search size={15} className="absolute left-3 top-2.5 text-slate-400"/><input className="field w-56 pl-9" placeholder={`Search ${config.title.toLowerCase()}...`} value={search} onChange={event=>setSearch(event.target.value)}/></div><div className="relative"><Filter size={14} className="pointer-events-none absolute left-3 top-2.5 text-slate-400"/><select className="field w-40 pl-9" value={statusFilter} onChange={event=>setStatusFilter(event.target.value)}>{['All statuses','Active','Draft','Paused','Invited','Error'].map(status=><option key={status}>{status}</option>)}</select></div>{kind==='roles'&&<select className="field w-36" value={typeFilter} onChange={event=>setTypeFilter(event.target.value)}>{['All types','System','Default','Custom'].map(t=><option key={t}>{t}</option>)}</select>}{(kind==='users'||kind==='groups')&&<select className="field w-44" value={sourceFilter} onChange={event=>setSourceFilter(event.target.value)}>{sourceOptions.map(s=><option key={s}>{s}</option>)}</select>}</div><div className="flex items-center gap-2">{selectedIds.length>0 && <Button size="sm" onClick={()=>bulk.mutate(selectedIds)} disabled={bulk.isPending}>Pause {selectedIds.length} selected</Button>}<Button size="icon" variant="ghost" aria-label="Refresh" onClick={()=>query.refetch()}><RefreshCw size={16}/></Button></div></div>
      {query.isLoading?<div className="p-5"><Loading/></div>:query.isError?<ErrorState message={query.error.message} retry={()=>query.refetch()}/>:table.getRowModel().rows.length===0?<EmptyState icon={Search} title={search||statusFilter!=='All statuses'?'No matching records':`No ${config.title.toLowerCase()} yet`} description={search||statusFilter!=='All statuses'?'Try a different search or status filter.':keycloakInventory?'No identity providers are visible in the selected Keycloak realm. Configure them in Keycloak.':`Create your first ${config.singular} to get started.`} action={!keycloakInventory&&!search&&statusFilter==='All statuses'?<Button onClick={()=>launch()}><Plus size={15}/>{config.createLabel}</Button>:undefined}/>:<div className="overflow-x-auto"><table className="w-full min-w-[760px] border-collapse"><thead><tr className="border-b border-slate-100 bg-slate-50/70 dark:border-slate-700 dark:bg-[#14233a]/60">{table.getHeaderGroups().map(group=>group.headers.map(header=><th key={header.id} className="table-head px-4 py-3" onClick={header.column.getToggleSortingHandler()}><span className={header.column.getCanSort()?'inline-flex cursor-pointer items-center gap-1':''}>{flexRender(header.column.columnDef.header,header.getContext())}{header.column.getCanSort()&&(header.column.getIsSorted()==='asc'?<ArrowUp size={12}/>:header.column.getIsSorted()==='desc'?<ArrowDown size={12}/>:<ArrowUpDown size={12} className="opacity-40"/>)}</span></th>))}</tr></thead><tbody>{table.getRowModel().rows.map(row=><tr key={row.id} className="border-b border-slate-100 last:border-0 hover:bg-slate-50/70 dark:border-slate-700/60 dark:hover:bg-slate-800/40">{row.getVisibleCells().map(cell=><td key={cell.id} className="px-4 py-3.5 text-sm">{flexRender(cell.column.columnDef.cell,cell.getContext())}</td>)}</tr>)}</tbody></table></div>}
      <div className="flex items-center justify-between border-t border-slate-100 px-4 py-3 text-xs muted dark:border-slate-700"><span>Showing {table.getRowModel().rows.length} of {serverTotal} total records</span><div className="flex items-center gap-2"><span>Page {serverPage} of {Math.max(1,Math.ceil(serverTotal/serverPageSize))}</span><Button size="icon" variant="ghost" disabled={serverPage<=1} onClick={()=>setServerPage(p=>Math.max(1,p-1))} aria-label="Previous page"><ChevronLeft size={15}/></Button><Button size="icon" variant="ghost" disabled={serverPage>=Math.max(1,Math.ceil(serverTotal/serverPageSize))} onClick={()=>setServerPage(p=>p+1)} aria-label="Next page"><ChevronRight size={15}/></Button></div></div></div>
    <Dialog open={open} onOpenChange={setOpen} title={editing?`Edit ${config.singular}`:config.createLabel} description={kind==='applications'?'Configure the application before connecting identity and permissions.':`Configure this ${config.singular} for ${appId==='global'?'the platform':'the selected application'}.`} wide={kind==='roles'||kind==='applications'||kind==='policies'}>
      {kind==='applications' && <div className="mb-5 flex items-center gap-2">{['Details','Connection','Review'].map((step,index)=><div key={step} className="flex items-center gap-2 text-xs"><span className={`flex h-6 w-6 items-center justify-center rounded-full ${wizardStep>=index?'bg-blue-600 text-white':'bg-slate-100 text-slate-500 dark:bg-slate-800'}`}>{wizardStep>index?<Check size={13}/>:index+1}</span><span className={wizardStep===index?'font-semibold':''}>{step}</span>{index<2&&<span className="mx-2 h-px w-6 bg-slate-200"/>}</div>)}</div>}
      <form onSubmit={form.handleSubmit(submit)} className="space-y-4">{(kind!=='applications'||wizardStep===0)&&<><div className="grid gap-4 sm:grid-cols-2"><Field label="Name" error={form.formState.errors.name?.message}><input className="field" placeholder={fieldPlaceholder[kind]} {...form.register('name')}/></Field><Field label={kind==='applications'?'Application type':'Type'} hint={['roles','scopes','policies'].includes(kind)&&form.watch('type')==='System'?'System items are locked after creation and cannot be edited or deleted.':undefined}><select className="field" {...form.register('type')}>{typeOptions[kind]?.map(option=><option key={option}>{option}</option>)}</select></Field></div><Field label="Description" error={form.formState.errors.description?.message}><textarea className="textarea" placeholder="Describe its purpose and access model" {...form.register('description')}/></Field></>}
        {(kind!=='applications'||wizardStep===1)&&<SpecialFields kind={kind} form={form} resources={(resources.data||[])} existingCallback={editing?.config?.brokerCallbackUrl} selectedActions={selectedActions} setSelectedActions={setSelectedActions} syncing={syncing} onSync={kind==='groups'?()=>syncCurrentDirectory('groups'):syncDirectory} showKeycloak={showKeycloak}/>}
        {kind==='applications'&&wizardStep===2&&<div className="rounded-lg border border-slate-200 p-4 text-sm dark:border-slate-700"><p className="font-semibold">Ready to register</p><p className="mt-2 muted">{form.watch('name')||'New application'} · {form.watch('type')} · {form.watch('environment')}</p><div className="mt-3 space-y-1 text-xs"><p><span className="muted">Backend:</span> {form.watch('backendBaseUrl')}</p><p><span className="muted">Framework:</span> {form.watch('backendFramework')} · {form.watch('integrationMethod')}</p>{form.watch('healthCheckEndpoint')&&<p><span className="muted">Health check:</span> {form.watch('healthCheckEndpoint')}</p>}</div><p className="mt-3 text-xs muted">Nexyom will generate a unique application ID and provision its isolated RBAC database. Roles, users, groups, and mappings are configured in its workspace afterward.</p></div>}
        <div className="flex justify-between border-t border-slate-100 pt-4 dark:border-slate-700"><div>{kind==='applications'&&wizardStep>0&&<Button type="button" onClick={()=>setWizardStep(wizardStep-1)}>Back</Button>}</div><div className="flex gap-2"><Button type="button" onClick={()=>setOpen(false)}>Cancel</Button>{kind==='applications'&&wizardStep<2?<Button type="button" variant="primary" onClick={async()=>{if(wizardStep===0){const valid=await form.trigger(['name','description','type']);if(!valid)return}if(wizardStep===1&&!validateApplicationFields(form.getValues()))return;setWizardStep(wizardStep+1)}}>Continue <ChevronRight size={15}/></Button>:<Button type="submit" variant="primary" disabled={save.isPending}>{save.isPending?'Saving...':editing?'Save changes':kind==='applications'?'Register application':'Create'}</Button>}</div></div>
      </form></Dialog>
    <Dialog wide={kind==='users'||kind==='groups'} open={!!detail} onOpenChange={()=>setDetail(null)} title={detail?.name||''} description={detail?.description} footer={<><Button onClick={()=>setDetail(null)}>Close</Button>{detail&&isLockedSystem(detail)?<Badge tone="warning"><Lock size={12}/>System managed (read-only)</Badge>:!keycloakInventory&&<Button variant="primary" onClick={()=>{const item=detail;setDetail(null);if(item)launch(item)}}>Edit configuration</Button>}</>}>
      {kind==='users'&&detail&&auth.live ? (
        <UserDetailPanel userId={detail.id} onChanged={()=>invalidate()} />
      ) : kind==='groups'&&detail&&auth.live ? (
        <GroupDetailPanel groupId={detail.id} onChanged={()=>invalidate()} />
      ) : (
        <>
          <div className="grid grid-cols-2 gap-5 text-sm"><div><p className="section-title">Status</p><div className="mt-2"><Badge tone={statusTone(detail?.status||'')}>{detail?.status}</Badge></div></div><div><p className="section-title">Type</p><p className="mt-2">{detail?.type}</p></div><div><p className="section-title">Updated</p><p className="mt-2">{detail?.updatedAt?prettyDate(detail.updatedAt):'—'}</p></div><div><p className="section-title">Assignments</p><p className="mt-2">{detail?.count??'—'}</p></div></div>
          {kind==='applications'&&detail&&<div className="mt-5"><p className="section-title mb-2">Application ID</p><code className="block select-all rounded-md bg-slate-50 p-3 text-xs dark:bg-slate-800">{detail.id}</code></div>}
          {kind==='applications'&&detail&&<ApplicationIntegration key={detail.id} item={detail}/>}
          {kind==='identity-providers'&&detail?.config?.brokerCallbackUrl&&showKeycloak&&<div className="mt-5"><p className="section-title mb-2">Keycloak callback URL</p><code className="block select-all break-all rounded-md bg-slate-50 p-3 text-xs dark:bg-slate-800">{detail.config.brokerCallbackUrl}</code></div>}
          {detail?.tags?.length?<div className="mt-5"><p className="section-title mb-2">{kind==='roles'?'Permission grants':'Actions'}</p><div className="flex flex-wrap gap-2">{detail.tags.map(tag=><Badge key={tag} tone="info">{tag}</Badge>)}</div></div>:null}
          {kind==='roles'&&detail&&<RoleScopeToggles key={detail.id} role={detail}/>}
          {detail?.detail&&<div className="mt-5"><p className="section-title mb-2">Rule</p><code className="block rounded-md bg-slate-50 p-3 text-xs dark:bg-slate-800">{detail.detail}</code></div>}
        </>
      )}
    </Dialog>
    {showKeycloak&&<Dialog open={importOpen} onOpenChange={setImportOpen} title="Import Keycloak groups" description="Choose which directory groups belong to this application." footer={<><Button onClick={()=>setImportOpen(false)} disabled={importGroups.isPending}>Cancel</Button><Button variant="primary" disabled={!selectedGroupIds.length||importGroups.isPending} onClick={()=>importGroups.mutate()}>{importGroups.isPending?'Importing...':'Import selected groups'}</Button></>}>
      <p className="mb-3 text-xs muted">Only members of the selected groups are imported. Add users to groups in Keycloak before syncing them here.</p>
      {keycloakGroups.isLoading?<Loading/>:keycloakGroups.isError?<ErrorState message={keycloakGroups.error.message} retry={()=>keycloakGroups.refetch()}/>:!keycloakGroups.data?.length?<p className="text-xs muted">No Keycloak groups are available in the configured realm.</p>:<div className="max-h-52 space-y-2 overflow-y-auto">{keycloakGroups.data.map(group=><label key={group.id} className="flex items-center gap-2 text-sm"><input type="checkbox" checked={selectedGroupIds.includes(group.id)} onChange={event=>setSelectedGroupIds(current=>event.target.checked?[...current,group.id]:current.filter(id=>id!==group.id))}/><span>{group.name}</span>{group.selected&&<span className="text-xs muted">Already imported</span>}</label>)}</div>}
      <Field label="Map to role (optional)"><SearchableSelect kind="roles" statusFilter="Active" value={importRoleId} onChange={val => setImportRoleId(val)} placeholder="No role mapping" className="mt-2" /></Field>
    </Dialog>}
    {kind==='policies'&&<PolicyImportDialog open={!!policyImportMode} mode={policyImportMode||'single'} appId={appId&&appId!=='global'?appId:'primary'} onClose={()=>setPolicyImportMode(null)} onDone={()=>invalidate()} onFillSingle={payload=>launch({id:'',appId:appId&&appId!=='global'?appId:'primary',name:payload.name||'',description:payload.description||'',status:payload.status||'Active',type:payload.type||'Conditional',detail:payload.detail||'',config:payload.config||{}})}/>}
    {(kind==='roles'||kind==='permissions'||kind==='resources')&&<AccessModelImportDialog open={modelImportOpen} focus={kind} appId={appId&&appId!=='global'?appId:'primary'} onClose={()=>setModelImportOpen(false)} onDone={()=>{qc.invalidateQueries({queryKey:['records','roles']});qc.invalidateQueries({queryKey:['records','permissions']});qc.invalidateQueries({queryKey:['records','resources']});qc.invalidateQueries({queryKey:['endpoints']})}}/>}
    <Dialog open={!!deleting} onOpenChange={()=>setDeleting(null)} title={`Delete ${config.singular}?`} description={`This removes ${deleting?.name} from the configuration.`} footer={<><Button onClick={()=>setDeleting(null)}>Cancel</Button><Button variant="danger" disabled={remove.isPending} onClick={()=>deleting&&remove.mutate(deleting)}>{remove.isPending?'Deleting...':'Delete'}</Button></>}><p className="text-sm muted">This action cannot be undone. Related configuration should be reviewed separately.</p></Dialog>
  </>
}

function RoleScopeToggles({ role }: { role: RecordItem }) {
  const { appId, showToast } = useUI()
  const qc = useQueryClient()
  const activeAppId = appId && appId !== 'global' && appId !== 'primary' ? appId : undefined
  const togglesQ = useQuery({ queryKey: ['role-scope-toggles', activeAppId], queryFn: () => api.roleScopeToggles(activeAppId), enabled: auth.live })
  const save = useMutation({
    mutationFn: (scopeIds: string[]) => {
      const targetAppId = activeAppId
      return api.saveRoleScopes(role.id, scopeIds, targetAppId).then(res => ({ res, targetAppId }))
    },
    onSuccess: ({ res, targetAppId }) => {
      qc.invalidateQueries({ queryKey: ['role-scope-toggles', targetAppId] })
      showToast(res.enabledScopeIds.length ? `Restricted '${role.name}' to ${res.enabledScopeIds.length} scope(s)` : `'${role.name}' enabled for all scopes`)
    },
    onError: (err: Error) => showToast(err.message),
  })
  const lockedRole = role.type === 'System' || role.type === 'Built-in'
  const scopes = togglesQ.data?.scopes || []
  const enabledIds = togglesQ.data?.roles.find(r => r.id === role.id)?.enabledScopeIds || []

  if (!auth.live) return null
  return (
    <div className="mt-5 border-t border-slate-100 pt-4 dark:border-slate-700">
      <div className="mb-2 flex items-center justify-between gap-2">
        <p className="section-title">Scope-wise access toggles</p>
        <Badge tone={enabledIds.length ? 'info' : 'neutral'}>{enabledIds.length ? `${enabledIds.length} selected` : 'All scopes (default)'}</Badge>
      </div>
      <p className="mb-3 text-[11px] muted">
        {lockedRole ? 'System roles are locked and cannot be changed.' : 'Toggle scopes ON to restrict this role to specific scopes. Configure explicit Global, Scoped, or No Access modes in Role Settings.'}
      </p>
      {scopes.length === 0 ? (
        <p className="text-xs muted">No scopes created yet.</p>
      ) : (
        <div className="flex flex-wrap gap-2">
          {scopes.map(s => {
            const on = enabledIds.includes(s.id)
            return (
              <button
                key={s.id}
                type="button"
                role="switch"
                aria-checked={on}
                disabled={lockedRole || save.isPending}
                onClick={() => {
                  const next = on ? enabledIds.filter(id => id !== s.id) : [...enabledIds, s.id]
                  save.mutate(next)
                }}
                className={`inline-flex items-center gap-2 rounded-full border px-3 py-1.5 text-xs font-semibold transition disabled:cursor-not-allowed disabled:opacity-50 ${
                  on
                    ? 'border-emerald-300 bg-emerald-50 text-emerald-700 dark:border-emerald-500/40 dark:bg-emerald-500/15 dark:text-emerald-300'
                    : 'border-slate-200 bg-slate-50 text-slate-600 hover:border-blue-300 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300'
                }`}
              >
                <span className={`relative inline-flex h-4 w-7 items-center rounded-full transition ${on ? 'bg-emerald-600' : 'bg-slate-300 dark:bg-slate-600'}`}>
                  <span className={`inline-block h-3 w-3 transform rounded-full bg-white transition ${on ? 'translate-x-3.5' : 'translate-x-0.5'}`} />
                </span>
                <span>{s.name}</span>
              </button>
            )
          })}
        </div>
      )}
    </div>
  )
}

function ApplicationIntegration({item}:{item:RecordItem}) {
  const settings=item.config||{}
  const [checking,setChecking]=useState(false)
  const [result,setResult]=useState<{success:boolean;message:string}|null>(null)
  let healthUrl:string|undefined
  if(settings.backendBaseUrl&&settings.healthCheckEndpoint?.startsWith('/')&&!settings.healthCheckEndpoint.startsWith('//')){
    try {
      const base=new URL(settings.backendBaseUrl)
      if(['http:','https:'].includes(base.protocol)){
        const target=new URL(settings.healthCheckEndpoint,base)
        if(target.origin===base.origin)healthUrl=target.toString()
      }
    } catch { /* Older records may not have a valid backend URL. */ }
  }
  async function checkConnection(){
    setChecking(true)
    setResult(null)
    try { setResult(await api.checkApplicationConnection(item.id)) }
    catch(error) { setResult({success:false,message:error instanceof Error?error.message:'Connection check failed'}) }
    finally { setChecking(false) }
  }
  return <div className="mt-5 space-y-4 border-t border-slate-100 pt-5 text-xs dark:border-slate-700">
    <div><p className="section-title">Application integration</p><p className="mt-1 muted">Connection settings are saved per application. Edit this application to change its URLs, framework, method, or health path.</p></div>
    <div className="grid gap-4 sm:grid-cols-2">{[['Application URL',settings.url],['Backend Base URL',settings.backendBaseUrl],['Environment',settings.environment],['Backend Framework',settings.backendFramework],['Integration Method',settings.integrationMethod],['External client reference',settings.clientId]].filter(([,value])=>value).map(([label,value])=><div key={label}><p className="section-title mb-1">{label}</p><p className="break-all font-medium">{value}</p></div>)}</div>
    <div><p className="section-title mb-1">Health endpoint</p>{healthUrl?<a className="break-all font-medium text-blue-600 hover:underline" href={healthUrl} target="_blank" rel="noopener noreferrer">{healthUrl}</a>:<p className="muted">Add a backend URL and health-check path in Edit configuration.</p>}<div className="mt-3"><Button type="button" size="sm" onClick={checkConnection} disabled={checking||!auth.live}>{checking?'Checking connection...':'Check connection'}</Button>{!auth.live&&<p className="mt-2 muted">Connection checks require the live RBAC backend.</p>}{result&&<p role="status" className={`mt-2 font-medium ${result.success?'text-green-700 dark:text-green-400':'text-red-700 dark:text-red-400'}`}>{result.message}</p>}<p className="mt-2 muted">Checks whether the RBAC server can reach the saved health endpoint; it does not verify that your application enforces RBAC decisions.</p></div></div>
    <div className="rounded-md border border-blue-100 bg-blue-50/60 p-3 text-blue-800 dark:border-blue-500/20 dark:bg-blue-500/10 dark:text-blue-200"><p className="font-semibold">Connect authorization</p><p className="mt-1">Configure your application backend to call <code>POST /api/v1/decisions</code> with this application ID, the user's verified identity subject, resource, and action. Enforce the returned decision in your backend; registering URLs does not add middleware to another service.</p></div>
  </div>
}

function SpecialFields({kind,form,resources,existingCallback,selectedActions,setSelectedActions,syncing,onSync,showKeycloak}:{kind:EntityKind;form:ReturnType<typeof useForm<FormValues>>;resources:RecordItem[];existingCallback?:string;selectedActions:string[];setSelectedActions:(value:string[])=>void;syncing:boolean;onSync:()=>void;showKeycloak:boolean}) {
  const backendFramework=form.watch('backendFramework')
  useEffect(()=>{
    if(kind==='applications'&&/\b(fastapi|django|express|nestjs|node\.?js)\b/i.test(backendFramework||'')&&!form.getValues('integrationMethod')){
      form.setValue('integrationMethod','Middleware',{shouldValidate:true})
    }
  },[kind,backendFramework,form])
  if(kind==='applications')return <div className="space-y-4"><Field label="Application URL" hint="Optional frontend URL; it does not configure authentication." error={form.formState.errors.url?.message}><input className="field" placeholder="https://app.example.com" {...form.register('url')}/></Field><div className="grid gap-4 sm:grid-cols-2"><Field label="External client reference" hint="Optional. Nexyom generates the application ID."><input className="field" placeholder="Application client reference" {...form.register('clientId')}/></Field><Field label="Environment"><select className="field" {...form.register('environment')}><option>Development</option><option>Staging</option><option>Production</option></select></Field></div><Field label="Backend Base URL" hint="Required. Use HTTPS for production environments." error={form.formState.errors.backendBaseUrl?.message}><input className="field" placeholder="https://api.example.com" {...form.register('backendBaseUrl')}/></Field><div className="grid gap-4 sm:grid-cols-2"><Field label="Backend Framework" hint="Enter the framework used by this application." error={form.formState.errors.backendFramework?.message}><input className="field" placeholder="e.g. FastAPI" {...form.register('backendFramework')}/></Field><Field label="Integration Method" error={form.formState.errors.integrationMethod?.message}><select className="field" {...form.register('integrationMethod')}><option value="">Choose method</option><option value="Gateway">With Gateway (Zero app code changes)</option><option value="Middleware">Without Gateway (Minimal backend code + rbac_schema.sql)</option></select></Field></div><Field label="Health Check Endpoint" hint="Optional path relative to the backend URL." error={form.formState.errors.healthCheckEndpoint?.message}><input className="field" placeholder="/health/ready" {...form.register('healthCheckEndpoint')}/></Field></div>
  if(kind==='identity-providers'){
    const alias=form.watch('name').toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'').slice(0,110)
    const kcUrl = import.meta.env.VITE_KEYCLOAK_URL || (import.meta.env.DEV ? 'http://localhost:8080' : '')
    const kcRealm = import.meta.env.VITE_KEYCLOAK_REALM || (import.meta.env.DEV ? 'nexyom' : '')
    const callback=existingCallback||(kcUrl&&kcRealm?`${kcUrl.replace(/\/$/,'')}/realms/${kcRealm}/broker/${alias}/endpoint`:'')
    return <div className="grid gap-4 sm:grid-cols-2"><Field label="Protocol"><select className="field" {...form.register('protocol')}><option>OIDC</option><option>SAML 2.0</option><option>LDAP</option></select></Field><Field label="Synchronization"><select className="field" {...form.register('sync')}><option>Manual</option><option>Hourly</option><option>Daily</option></select></Field><div className="sm:col-span-2"><Field label="Issuer / directory URL" error={form.formState.errors.url?.message} hint="For Entra ID, use the tenant issuer ending in /v2.0."><input className="field" placeholder="https://identity.example.com/realms/company" {...form.register('url')}/></Field></div><Field label="Client ID" error={form.formState.errors.clientId?.message}><input className="field" placeholder="Identity provider client ID" {...form.register('clientId')}/></Field><Field label="Client secret" error={form.formState.errors.clientSecret?.message} hint="Encrypted by the API; leave blank to keep the current secret."><input type="password" autoComplete="new-password" className="field" {...form.register('clientSecret')}/></Field>{showKeycloak&&<div className="sm:col-span-2"><Field label="Keycloak callback URL" hint="Add this redirect URI to the application registration in your identity provider."><input className="field font-mono text-xs" readOnly value={alias?callback:''}/></Field></div>}</div>
  }
  if(kind==='groups')return <div className="space-y-4"><Field label="Directory group ID"><input className="field" placeholder="e.g. cn=commerce-ops" {...form.register('mapping')}/></Field><Field label="Mapped role"><SearchableSelect kind="roles" statusFilter="Active" valueKey="name" value={form.watch('owner')||''} onChange={val=>form.setValue('owner',val,{shouldValidate:true})} placeholder="No role mapped"/></Field><Button type="button" size="sm" onClick={onSync} disabled={syncing}><RefreshCw size={14} className={syncing?'animate-spin':''}/>{syncing?'Synchronizing...':'Run directory sync'}</Button><p className="text-xs muted">Live sync refreshes members of {showKeycloak?'Keycloak':'directory'} groups already imported into this application.</p></div>
  if(kind==='roles')return <div><p className="mb-2 text-xs font-semibold">Resource-action permission matrix</p><div className="max-h-52 overflow-y-auto rounded-md border border-slate-200 dark:border-slate-700">{resources.length?resources.map(resource=><div key={resource.id} className="flex items-center justify-between gap-3 border-b border-slate-100 px-3 py-2 last:border-0 dark:border-slate-700"><span className="text-xs font-semibold">{resource.name}</span><div className="flex flex-wrap gap-3">{(resource.tags||[]).map(action=>{const key=`${resource.name.toLowerCase()}:${action}`;return <label key={key} className="flex cursor-pointer items-center gap-1.5 text-xs muted"><input type="checkbox" className="accent-blue-600" checked={selectedActions.includes(key)} onChange={event=>setSelectedActions(event.target.checked?[...selectedActions,key]:selectedActions.filter(item=>item!==key))}/>{action}</label>})}</div></div>):<p className="p-4 text-xs muted">Create a resource to define permission grants.</p>}</div></div>
  if(kind==='permissions'){
    const selectedResName=form.watch('mapping')
    const selectedRes=resources.find(item=>item.name===selectedResName)
    const supportedActions=selectedRes?.tags||[]
    const currentAction=form.watch('detail')||''
    return <div className="grid gap-4 sm:grid-cols-2"><Field label="Resource"><select className="field" value={selectedResName||''} onChange={e=>{const nextRes=resources.find(r=>r.name===e.target.value);form.setValue('mapping',e.target.value,{shouldValidate:true});const nextActs=nextRes?.tags||[];form.setValue('detail',nextActs.includes(currentAction)?currentAction:(nextActs[0]||''),{shouldValidate:true})}}><option value="">Choose resource</option>{resources.map(item=><option key={item.id} value={item.name}>{item.name}</option>)}</select></Field><Field label="Action" hint={selectedRes?(supportedActions.length?`Supported actions for ${selectedRes.name} (loaded from backend)`:`No actions configured on ${selectedRes.name}. Add actions in Resources first.`):'Select a resource to load its supported actions.'} error={form.formState.errors.detail?.message}><select className="field" disabled={!selectedRes||supportedActions.length===0} {...form.register('detail')}><option value="">{selectedRes?(supportedActions.length?'Choose action':'No actions available'):'Choose resource first'}</option>{supportedActions.map(act=><option key={act} value={act}>{act}</option>)}</select></Field></div>
  }
  if(kind==='resources')return <Field label="Available actions" hint="Select read, write, or both."><div className="flex flex-wrap gap-4 pt-1">{(['read','write'] as const).map(act=>{const current=(form.watch('actions')||'').split(',').map(s=>s.trim()).filter(Boolean);const checked=current.includes(act);return <label key={act} className="flex cursor-pointer items-center gap-2 text-xs font-medium"><input type="checkbox" className="accent-blue-600" checked={checked} onChange={e=>{const next=e.target.checked?[...new Set([...current,act])]:current.filter(v=>v!==act);form.setValue('actions',next.join(', '),{shouldValidate:true})}}/><span className="capitalize">{act}</span></label>})}</div></Field>
  if(kind==='scopes')return <div className="grid gap-4 sm:grid-cols-2"><Field label="Context key"><input className="field" placeholder="e.g. resource.region" {...form.register('scopeKey')}/></Field><Field label="Resolution strategy"><select className="field" {...form.register('mapping')}><option>Exact match</option><option>Hierarchy</option><option>Owner match</option></select></Field></div>
  if(kind==='policies')return <PolicyBuilderFields form={form} resources={resources}/>
  if(kind==='users')return <div className="grid gap-4 sm:grid-cols-2"><Field label="Role assignment"><SearchableSelect kind="roles" statusFilter="Active" valueKey="name" value={form.watch('owner')||''} onChange={val=>form.setValue('owner',val,{shouldValidate:true})} placeholder="No role assigned"/></Field><Field label="Identity provider"><SearchableSelect kind="identity-providers" valueKey="name" value={form.watch('mapping')||''} onChange={val=>form.setValue('mapping',val,{shouldValidate:true})} placeholder="No provider selected"/></Field></div>
  return null
}
