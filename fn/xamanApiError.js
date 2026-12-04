// The answer to the user when the sign request of a sign-in could not be made.
//
// The SDK (payload.create with returnErrors) reports a refusal of the Xaman API as
//   "Error code <code>, see XUMM Dev Console, reference: <reference>"
// and an answer of the API that is no JSON (network, gateway) as
//   "Unexpected response from XUMM API [<method>:<endpoint>]".
// The HTTP status and the text of the API are not in the SDK error, so the answer here follows the code:
//   429  the application is over its limit (calls per minute, or sign requests per day)
//   810  the application is disabled
// The reference is the id of the call at the Xaman API: with it the developer and the support team find the call.
// An error that does not come from the API (database, ...) gets a general text: its own text stays in the log.

const REFUSAL = /^Error code (\d{1,6}), see XUMM Dev Console, reference: ([0-9a-fA-F-]{1,64})$/
const NO_ANSWER = /^Unexpected response from XUMM API\b/

const CODE_RATE_LIMITED = 429
const CODE_APPLICATION_DISABLED = 810

module.exports = function xamanApiError (error) {
  const text = typeof error === 'string' ? error : String(error?.message ?? '')
  const refusal = REFUSAL.exec(text)

  if (refusal) {
    const code = Number(refusal[1])
    const reference = refusal[2]
    const tail = ` (code ${code}, reference ${reference})`

    if (code === CODE_RATE_LIMITED) {
      return {
        fromApi: true,
        code,
        reference,
        status: 429,
        type: 'application_rate_limited',
        message: 'This application is rate limited: it made too many sign in requests. Sign in with Xaman is not possible for this application at this moment. Please try again later.' + tail
      }
    }

    if (code === CODE_APPLICATION_DISABLED) {
      return {
        fromApi: true,
        code,
        reference,
        status: 403,
        type: 'application_disabled',
        message: 'This application is disabled. Sign in with Xaman is not possible for this application.' + tail
      }
    }

    return {
      fromApi: true,
      code,
      reference,
      status: 502,
      type: 'xaman_api_refused',
      message: 'The Xaman API refused the sign in request of this application.' + tail
    }
  }

  if (NO_ANSWER.test(text)) {
    return {
      fromApi: true,
      status: 503,
      type: 'xaman_api_unavailable',
      message: 'The Xaman API gave no answer. Please try again in a moment.'
    }
  }

  return {
    fromApi: false,
    status: 503,
    type: 'xaman_signin_start_err',
    message: 'Could not start the Xaman Sign In. Please try again in a moment.'
  }
}

// The API answered, with no sign request and no error
module.exports.noPayload = () => ({
  fromApi: true,
  status: 502,
  type: 'xaman_api_no_payload',
  message: 'The Xaman API gave no sign in request. Please try again in a moment.'
})
