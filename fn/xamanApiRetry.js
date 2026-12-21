// A call to the Xaman API that is tried again when the API gave no answer.
//
// The SDK reports an answer that is no JSON, and a call that got no answer at all (network, gateway), as
//   "Unexpected response from XUMM API [<method>:<endpoint>]"
// Such a failure is often gone a moment later, so the call is made again after a short wait. A refusal of the API
// ("Error code <code>, ...") is an answer: it is not tried again.
//
// Use it for a read (the same answer each time). For the start of a sign-in it is used with one more try: when the
// first call did arrive, the result is a sign request that nobody opens, and it expires.

const NO_ANSWER = /^Unexpected response from XUMM API\b/

// The wait before each next try, in milliseconds. A test can change these.
const waits = { read: [300, 900], create: [300] }

const noAnswer = error => NO_ANSWER.test(String(error?.message ?? ''))

// Why the call failed, for the log: the SDK keeps the stack of the first error. One line, no URL.
const reason = error => String(error?.stack ?? error?.message ?? '')
  .split('\n')[0]
  .replace(/https?:\/\/\S+/g, '<url>')
  .replace(/[^\x20-\x7e]/g, ' ')
  .slice(0, 160)

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms))

module.exports = async function xamanApiRetry (call, waitsMs, onRetry) {
  for (let attempt = 0; ; attempt++) {
    try {
      return await call()
    } catch (e) {
      if (!noAnswer(e) || attempt >= waitsMs.length) throw e
      if (typeof onRetry === 'function') onRetry(e, attempt + 1)
      await sleep(waitsMs[attempt])
    }
  }
}

module.exports.waits = waits
module.exports.noAnswer = noAnswer
module.exports.reason = reason
