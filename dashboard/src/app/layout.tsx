import type {Metadata} from 'next'
import {cookies} from 'next/headers'
import {readThemePreference} from '../lib/theme'
import './globals.css'
export function generateMetadata():Metadata{const brand=process.env.KORDEX_PRODUCT_NAME?.trim()||'Kordex';return {title:{default:`Fleet overview | ${brand}`,template:`%s | ${brand}`},description:'Infrastructure operations and safe Kubernetes maintenance campaigns.'}}
export default async function RootLayout({children}:{children:React.ReactNode}){
  const preference=(await cookies()).get('kordex_theme')?.value
  const theme=readThemePreference(preference)
  return <html lang="en" data-theme={theme}><body>{children}</body></html>
}
