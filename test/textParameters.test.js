// Run: node test/textParameters.test.js
const assert = require('assert')
const http = require('http')
const express = require('express')
const bodyParser = require('body-parser')
const textParameters = require('../fn/textParameters')
const { notText } = textParameters

// 1. The rule itself
const fits = [
  undefined,
  null,
  {},
  { client_id: 'a', client_secret: 'b', code: 'c', redirect_uri: 'https://a.io/cb', grant_type: 'authorization_code' },
  { client_secret: '42' }, // digits as text are text
  { client_secret: '' },
  { client_secret: undefined },
  { scope: ['a', 'b'], state: 1, nonce: true }, // not one of the parameters of the rule
  ['client_secret', 1] // a list as the body: no parameter at all
]
for (const values of fits) assert.strictEqual(notText(values), undefined, JSON.stringify(values))

const refused = [
  [{ client_secret: 42 }, 'client_secret'],
  [{ client_secret: 1.5 }, 'client_secret'],
  [{ client_secret: true }, 'client_secret'],
  [{ client_secret: false }, 'client_secret'],
  [{ client_secret: 0 }, 'client_secret'],
  [{ client_secret: null }, 'client_secret'],
  [{ client_secret: ['a'] }, 'client_secret'],
  [{ client_secret: { a: 1 } }, 'client_secret'],
  [{ client_id: 4 }, 'client_id'],
  [{ code: 1 }, 'code'],
  [{ authorization_code: 1 }, 'authorization_code'],
  [{ code_verifier: 1 }, 'code_verifier'],
  [{ redirect_uri: ['https://a.io'] }, 'redirect_uri'],
  [{ grant_type: ['authorization_code'] }, 'grant_type'],
  [{ response_type: { a: 'code' } }, 'response_type'],
  [{ username: 0 }, 'username'],
  [{ password: 0 }, 'password'],
  [{ payload: 1 }, 'payload'],
  [{ c: 1 }, 'c']
]
for (const [values, name] of refused) assert.strictEqual(notText(values), name, JSON.stringify(values))

// 2. Behind the body parsers of index.js, in the same order
const app = express()
app.use(express.json())
app.use(bodyParser.urlencoded({ extended: false }))
app.use((req, res, next) => { req.server2server = true; next() }) // the answer as JSON, as for a backend caller
app.use(textParameters)
app.use((req, res) => res.status(200).json({ reached: true, body: req.body, query: req.query }))

const call = (port, { method = 'POST', path = '/token', type, body }) => new Promise((resolve, reject) => {
  const request = http.request({ port, method, path, headers: { accept: 'application/json', ...(type ? { 'content-type': type } : {}) } }, res => {
    let text = ''
    res.on('data', d => { text += d })
    res.on('end', () => resolve({ status: res.statusCode, json: JSON.parse(text) }))
  })
  request.on('error', reject)
  if (body !== undefined) request.write(body)
  request.end()
})

const server = app.listen(0, async () => {
  const port = server.address().port
  try {
    const json = body => ({ type: 'application/json', body: JSON.stringify(body) })
    const form = body => ({ type: 'application/x-www-form-urlencoded', body })
    const base = { grant_type: 'authorization_code', client_id: 'id', redirect_uri: 'https://a.io/cb', code: 'x' }

    // text values reach the handler, in JSON and as a form
    let r = await call(port, json({ ...base, client_secret: '42c1a0de' }))
    assert.strictEqual(r.status, 200)
    assert.strictEqual(r.json.body.client_secret, '42c1a0de')
    r = await call(port, form('grant_type=authorization_code&client_id=id&client_secret=42&code=x&redirect_uri=https%3A%2F%2Fa.io%2Fcb'))
    assert.strictEqual(r.status, 200)
    assert.strictEqual(r.json.body.client_secret, '42') // a form value is text, also when it is digits
    r = await call(port, { method: 'GET', path: '/auth?response_type=code&client_id=id&redirect_uri=https%3A%2F%2Fa.io%2Fcb&scope=a&scope=b' })
    assert.strictEqual(r.status, 200)
    r = await call(port, {}) // no body
    assert.strictEqual(r.status, 200)

    // another type does not reach the handler
    for (const value of [42, 0, true, false, null, ['a'], { a: 1 }]) {
      r = await call(port, json({ ...base, client_secret: value }))
      assert.strictEqual(r.status, 400, JSON.stringify(value))
      assert.strictEqual(r.json.error, 'invalid_request')
      assert.strictEqual(r.json.error_description, 'Parameter `client_secret` must be a text value.')
      assert.strictEqual(r.json.reached, undefined)
    }
    r = await call(port, json({ ...base, client_id: 4, client_secret: 'a' }))
    assert.strictEqual(r.status, 400)
    r = await call(port, form('client_id=a&client_id=b')) // a parameter two times is a list
    assert.strictEqual(r.status, 400)
    r = await call(port, { method: 'GET', path: '/auth?client_id[a]=1' })
    assert.strictEqual(r.status, 400)
    r = await call(port, { method: 'GET', path: '/signin?payload=a&payload=b' })
    assert.strictEqual(r.status, 400)

    console.log('textParameters: all checks passed')
  } catch (error) {
    console.error(error)
    process.exitCode = 1
  } finally {
    server.close()
  }
})
