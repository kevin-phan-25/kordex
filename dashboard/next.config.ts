import type {NextConfig} from 'next'
import {contentSecurityPolicy} from './src/lib/content-security-policy'

const sharpRuntimePackages = [
  'node_modules/sharp',
  'node_modules/sharp/**',
  'node_modules/sharp/**/*',
  'node_modules/@img/sharp-*',
  'node_modules/@img/sharp-*/*',
  'node_modules/@img/sharp-*/**/*',
  'node_modules/@img/sharp-libvips-*',
  'node_modules/@img/sharp-libvips-*/*',
  'node_modules/@img/sharp-libvips-*/**/*',
]

const config:NextConfig={
  poweredByHeader:false,
  output:'standalone',
  serverExternalPackages:['openid-client','undici'],
  // Dashboard source does not use next/image; avoid shipping its optional
  // image-optimization runtime and the corresponding Sharp/libvips packages.
  images:{unoptimized:true},
  // Next's production server trace is separate from the app route traces.
  outputFileTracingExcludes:{
    '/*':sharpRuntimePackages,
    'next-server':sharpRuntimePackages,
  },
  async headers(){return [{source:'/:path*',headers:[{key:'X-Content-Type-Options',value:'nosniff'},{key:'Referrer-Policy',value:'same-origin'},{key:'X-Frame-Options',value:'DENY'},{key:'Permissions-Policy',value:'camera=(), microphone=(), geolocation=()'},{key:'Content-Security-Policy',value:contentSecurityPolicy(process.env.NODE_ENV==='development')}]}]}
}
export default config
