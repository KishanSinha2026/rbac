import { create } from 'zustand'
type Theme = 'light'|'dark'
interface UIState { appId:string; theme:Theme; collapsed:boolean; mobileNav:boolean; toast:string|null; setApp:(id:string)=>void; toggleTheme:()=>void; toggleCollapsed:()=>void; setMobileNav:(value:boolean)=>void; showToast:(value:string)=>void; clearToast:()=>void }
const savedTheme = localStorage.getItem('nexyom-theme') === 'dark' ? 'dark' : 'light'
document.documentElement.classList.toggle('dark', savedTheme==='dark')
export const useUI = create<UIState>((set, get) => ({
  appId: 'primary',
  theme: savedTheme,
  collapsed: false,
  mobileNav: false,
  toast: null,
  setApp: appId => set({ appId: appId || 'primary' }),
  toggleTheme: () => {
    const theme = get().theme === 'dark' ? 'light' : 'dark'
    localStorage.setItem('nexyom-theme', theme)
    document.documentElement.classList.toggle('dark', theme === 'dark')
    set({ theme })
  },
  toggleCollapsed: () => set(state => ({ collapsed: !state.collapsed })),
  setMobileNav: mobileNav => set({ mobileNav }),
  showToast: toast => { set({ toast }); setTimeout(() => { if (get().toast === toast) set({ toast: null }) }, 4200) },
  clearToast: () => set({ toast: null }),
}))
