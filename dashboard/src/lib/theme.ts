export const themePreferences=['system','dark','light'] as const
export type ThemePreference=typeof themePreferences[number]

export function readThemePreference(value:string|undefined):ThemePreference{
  return themePreferences.includes(value as ThemePreference)?value as ThemePreference:'system'
}

export function nextThemePreference(value:ThemePreference):ThemePreference{
  return themePreferences[(themePreferences.indexOf(value)+1)%themePreferences.length]
}
