const returnError = require('./returnError')

// The parameters that name a client, a user or a code are text. A JSON body can hold a number, a boolean, a list or
// an object in their place, and a query string a list or an object. Such a value has no meaning for these parameters,
// and the database compares a number with a text column by another rule than text with text. So a request that has
// one of them in another type than text is refused, before any handler reads it.
const TEXT_PARAMETERS = [
  'client_id',
  'client_secret',
  'code',
  'authorization_code',
  'code_verifier',
  'redirect_uri',
  'grant_type',
  'response_type',
  'username',
  'password',
  'payload',
  'c'
]

// The name of the first of these parameters that is there and is not text. All fit: undefined.
const notText = function notText (values) {
  if (values === null || typeof values !== 'object') return undefined
  return TEXT_PARAMETERS.find(name => Object.prototype.hasOwnProperty.call(values, name) &&
    values[name] !== undefined && typeof values[name] !== 'string')
}

module.exports = function textParameters (req, res, next) {
  const name = notText(req.body) || notText(req.query)
  if (name !== undefined) {
    return returnError(req, res, 'invalid_request', 'Parameter `' + name + '` must be a text value.', 400, {})
  }
  next()
}

module.exports.notText = notText
module.exports.TEXT_PARAMETERS = TEXT_PARAMETERS
