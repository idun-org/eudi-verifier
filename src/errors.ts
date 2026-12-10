export type VerificationErrorCode =
  | 'invalid_configuration'
  | 'expired_session'
  | 'replayed_response'
  | 'invalid_response'
  | 'invalid_presentation'
  | 'claims_not_satisfied'

export class VerificationError extends Error {
  constructor(readonly code: VerificationErrorCode, message: string, options?: ErrorOptions) {
    super(message, options)
    this.name = 'VerificationError'
  }
}

export function requireHttps(value: string): string {
  let url: URL
  try {
    url = new URL(value)
  } catch {
    throw new VerificationError('invalid_configuration', 'Expected an absolute HTTPS URL')
  }
  if (url.protocol !== 'https:' || url.username || url.password || url.hash) {
    throw new VerificationError('invalid_configuration', 'Expected HTTPS without credentials or a fragment')
  }
  return value
}
