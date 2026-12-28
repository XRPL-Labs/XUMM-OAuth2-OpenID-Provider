// First: errors that no handler caught are logged from here on
require('./fn/processErrors')()

const config = require('./config')
const jwtAuth = require('./fn/jwtAuth')
const {auth, signin, token} = require('./functions')
const fetch = (...args) => import('node-fetch').then(({default: fetch}) => fetch(...args))
const cors = require('cors')

const express = require('express')
const helmet = require('helmet')

const bodyParser = require('body-parser')
const textParameters = require('./fn/textParameters')

const app = express()

app.use(cors({}))

app.use(helmet.contentSecurityPolicy({
  directives: {
    formAction: null,
    upgradeInsecureRequests: [],
    scriptSrc: [ "'self'", "https://xumm.app", "https://kit.fontawesome.com" ],
    connectSrc: [ "'self'", "https://xumm.app", "https://kit.fontawesome.com", "https://*.fontawesome.com" ],
    imgSrc: [ "'self'", "https://xumm.app" ],
    styleSrc: [ "'self'", "https://xumm.app", "'unsafe-inline'", "https://fonts.googleapis.com", "https://stackpath.bootstrapcdn.com", "https://kit.fontawesome.com", "https://use.typekit.net", "https://p.typekit.net", "https://*.fontawesome.com" ],
  },
}))

app.use(express.json())

app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*')
  
  if ('OPTIONS' === req.method) {
    // res.setHeader('Access-Control-Allow-Origin', '*')
    res.sendStatus(200)
    return res.end('')
  }

  let backendProbability = 0
  const amountOfUsableHeaders = Object.keys(req.headers).filter(k => k.slice(0, 3).toLowerCase() !== 'cf-' && k.slice(0, 2).toLowerCase() !== 'x-').length

  if (amountOfUsableHeaders < 6) backendProbability += 0.4
  if (req.headers?.referer) backendProbability += 0.2
  if (req.headers?.['upgrade-insecure-requests']) backendProbability -= 0.2
  if (req.headers?.['cache-control']) backendProbability -= 0.1
  if (req.headers?.['accept-language']) backendProbability -= 0.1
  if (req.headers?.['sec-fetch-site']) backendProbability -= 0.2
  if ((req.headers?.['user-agent'] || '').match(/mozilla|intel|firefox|gecko|webkit|safari|windows|chrome|x11/i)) backendProbability -= 0.1
  if ((req.headers?.accept || '').match(/application\/json/i)) backendProbability += 0.4
  if ((req.headers?.accept || '').match(/text\/html/i)) backendProbability -= 0.4
  if (req.headers?.accept === '*/*') backendProbability += 0.4

  if (backendProbability >= 0.4) {
    req.server2server = true
  }

  next()
})

app.use(bodyParser.urlencoded({ extended: false }))
// After both body parsers: the parameters of a client, a user or a code are text (fn/textParameters.js)
app.use(textParameters)

app.use('(/oauth)?/certs', async (req, res) => {
  res.json({keys: config.openid.certs})
})

app.use('(/oauth)?/.well-known/openid-configuration', async (req, res) => {
  res.json(config.openid.discovery)
})

app.use('(/oauth)?/userinfo', jwtAuth, async (req, res) => {
  // The account info is extra: without it (no JSON answer, time out) the user info is still answered. Before, an
  // error here left the request without a response.
  let xummInfo = {}
  try {
    const xummInfoCall = await fetch('https://xumm.app/api/v1/app/account-info/' + encodeURIComponent(String(req.user.sub)))
    xummInfo = await xummInfoCall.json()
  } catch (e) {
    console.log('userinfo: no account info', e?.message)
  }

  res.json({
    sub: req.user.sub,
    email: req.user.client_id + '+' + req.user.sub + '@' + (config.maildomain || 'oauth2.local'),
    picture: `https://xumm.app/avatar/${req.user.sub}.png`,
    ...(xummInfo?.account ? xummInfo : {}),
    networkType: req.user?.network_type,
    networkEndpoint: req.user?.network_endpoint,
    networkId: req.user?.network_id,
   })
})

app.use('(/oauth)?/auth(orize)?', auth)
app.use('(/oauth)?/signin', signin)
app.use('(/oauth)?/token', token)

app.use('(/oauth)?/assets', express.static('./assets'))

const server = app.listen(config.port, () => {
  console.log(`Service listening at :${config.port}`)
})

// The reverse proxy in front keeps its connections to this service open and uses them again (idle for up to 60 s).
// The default of Node is to close a connection that is idle for 5 s: a request that the proxy sends at that moment
// gets no answer (502 at the proxy; a POST is not sent again). So: keep an idle connection longer than the proxy does.
server.keepAliveTimeout = 75_000
server.headersTimeout = 80_000 // must be more than keepAliveTimeout
