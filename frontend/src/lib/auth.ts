const live=import.meta.env.VITE_USE_MOCK_API==='false'
const issuer=(import.meta.env.VITE_KEYCLOAK_URL||'http://localhost:8080').replace(/\/$/,'')
const realm=import.meta.env.VITE_KEYCLOAK_REALM||'nexyom'
const clientId=import.meta.env.VITE_KEYCLOAK_CLIENT_ID||'nexyom-access-ui'
const authority=`${issuer}/realms/${realm}/protocol/openid-connect`
const redirectUri=()=>`${location.origin}/`

function base64url(bytes:Uint8Array){return btoa(String.fromCharCode(...bytes)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=/g,'')}
function randomString(){return base64url(crypto.getRandomValues(new Uint8Array(32)))}

export const auth={
  live,
  get token(){const expiry=Number(sessionStorage.getItem('nexyom-token-expiry')||0);if(expiry&&Date.now()>expiry-30_000){sessionStorage.removeItem('nexyom-access-token');return null}return sessionStorage.getItem('nexyom-access-token')},
  get authenticated(){return !live||!!this.token},
  async login(forcePrompt = true){const verifier=randomString(),state=randomString();const digest=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(verifier));sessionStorage.setItem('nexyom-pkce-verifier',verifier);sessionStorage.setItem('nexyom-oidc-state',state);const url=new URL(`${authority}/auth`);const params:Record<string,string>={client_id:clientId,redirect_uri:redirectUri(),response_type:'code',scope:'openid profile email',code_challenge:base64url(new Uint8Array(digest)),code_challenge_method:'S256',state};if(forcePrompt)params.prompt='login';url.search=new URLSearchParams(params).toString();location.assign(url.toString())},
  async initialize(){if(!live)return;const url=new URL(location.href),code=url.searchParams.get('code'),state=url.searchParams.get('state');if(!code)return;if(state!==sessionStorage.getItem('nexyom-oidc-state'))throw Error('Invalid sign-in state');const verifier=sessionStorage.getItem('nexyom-pkce-verifier');if(!verifier)throw Error('Missing sign-in verifier');const response=await fetch(`${authority}/token`,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({grant_type:'authorization_code',client_id:clientId,redirect_uri:redirectUri(),code,code_verifier:verifier})});if(!response.ok)throw Error('Unable to complete Keycloak sign-in');const tokens=await response.json() as {access_token:string;id_token?:string;expires_in:number};sessionStorage.setItem('nexyom-access-token',tokens.access_token);if(tokens.id_token)sessionStorage.setItem('nexyom-id-token',tokens.id_token);sessionStorage.setItem('nexyom-token-expiry',String(Date.now()+tokens.expires_in*1000));sessionStorage.removeItem('nexyom-pkce-verifier');sessionStorage.removeItem('nexyom-oidc-state');history.replaceState({},'',url.pathname)},
  logout(){const idToken=sessionStorage.getItem('nexyom-id-token');sessionStorage.removeItem('nexyom-access-token');sessionStorage.removeItem('nexyom-id-token');sessionStorage.removeItem('nexyom-token-expiry');const params:Record<string,string>={client_id:clientId,post_logout_redirect_uri:redirectUri()};if(idToken)params.id_token_hint=idToken;location.assign(`${authority}/logout?${new URLSearchParams(params)}`)},
}
