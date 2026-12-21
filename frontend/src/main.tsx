import React from 'react'
import ReactDOM from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { App } from './app/App'
import { auth } from './lib/auth'
import './index.css'

const queryClient=new QueryClient({defaultOptions:{queries:{staleTime:30_000,retry:1}}})
async function start(){if(!auth.live){const {worker}=await import('./mocks/browser');await worker.start({onUnhandledRequest:'bypass'})}else if('serviceWorker' in navigator){const registrations=await navigator.serviceWorker.getRegistrations();await Promise.all(registrations.filter(registration=>registration.active?.scriptURL.endsWith('/mockServiceWorker.js')).map(registration=>registration.unregister()));if(navigator.serviceWorker.controller?.scriptURL.endsWith('/mockServiceWorker.js')){location.reload();return}}let error='';try{await auth.initialize()}catch(exc){error=exc instanceof Error?exc.message:'Sign-in failed'}ReactDOM.createRoot(document.getElementById('root')!).render(<React.StrictMode><QueryClientProvider client={queryClient}>{auth.authenticated?<App/>:<div className="flex min-h-screen items-center justify-center bg-[#f8fafc] p-6"><div className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-8"><h1 className="text-xl font-bold text-[#10233F]">Sign in to Nexyom Access</h1><p className="mt-2 text-sm text-slate-500">Your organization’s Keycloak identity broker will authenticate you.</p>{error&&<p role="alert" className="mt-4 text-sm text-red-600">{error}</p>}<button className="mt-6 h-10 w-full rounded-md bg-[#2563EB] text-sm font-semibold text-white" onClick={()=>auth.login()}>Continue with Keycloak</button></div></div>}</QueryClientProvider></React.StrictMode>)}
start()
