// Run: node test/redirectUriCheck.test.js
const assert = require('assert')
const check = require('../fn/redirectUriCheck')
const reg = urls => [[{ 'redirect-url': urls.join('\n') }]]
const allowed = (urls, uri) => !!check(reg(urls), uri)

const yes = [
  [['https://xpmarket.com'], 'https://xpmarket.com'],
  [['https://xpmarket.com'], 'https://xpmarket.com/'],
  [['https://xpmarket.com'], 'https://xpmarket.com/callback?x=1#y'],
  [['https://xpmarket.com'], 'https://xpmarket.com/callback?path=a\\b#c\\d'], // a backslash after the `?` is data
  // A fragment is data for the page: a route, a section, the result of another sign in
  [['https://xpmarket.com'], 'https://xpmarket.com/#/account'],
  [['https://xpmarket.com'], 'https://xpmarket.com#'],
  [['https://xpmarket.com/dashboard.html'], 'https://xpmarket.com/dashboard.html#section'],
  [['http://localhost:9000'], 'http://localhost:9000/#/escrow'],
  [['https://xpmarket.com'], 'https://xpmarket.com/#!/a/b/1'],
  [['https://xpmarket.com'], 'https://xpmarket.com/#access_token=a.b-c_d&token_type=bearer&user=a%40b.io'],
  [['myapp://callback'], 'myapp://callback#x'],
  // A query is data for the page; an `@` in a value is sent as its percent code
  [['https://xpmarket.com'], 'https://xpmarket.com/cb?mail=a%40b.io&next=%2Fhome'],
  [['https://xpmarket.com/cb'], 'https://xpmarket.com/cb?x=1&y=2#/route?z=3'],
  [['https://xpmarket.com/'], 'https://xpmarket.com/callback'],
  [['https://XPMarket.com'], 'https://xpmarket.com/callback'],
  [['https://xpmarket.com'], 'https://XPMARKET.COM/callback'],
  [['https://xpmarket.com/cb'], 'https://xpmarket.com/cb'],
  [['https://xpmarket.com/cb'], 'https://xpmarket.com/cb/'],
  [['https://xpmarket.com/cb'], 'https://xpmarket.com/cb/deeper'],
  [['https://xpmarket.com:8443'], 'https://xpmarket.com:8443/x'],
  [['https://xpmarket.com:443'], 'https://xpmarket.com/x'], // default port
  [['http://localhost:3000'], 'http://localhost:3000/'],
  [['http://localhost:3000'], 'http://localhost:3000/auth/callback'],
  [['http://localhost'], 'http://localhost/x'],
  [['http://127.0.0.1:5173'], 'http://127.0.0.1:5173/'],
  [['https://*.example.com'], 'https://a.example.com/x'],
  [['https://*.example.com'], 'https://a.b.example.com'],
  [['https://a.io', 'https://b.io'], 'https://b.io/x'],
  [['  https://a.io  ', 'https://b.io\r'], 'https://b.io/x'],
  [['myapp://callback'], 'myapp://callback'],
  [['myapp://callback'], 'myapp://callback/done'],
  [['https://xcannes.xyz/*'], 'https://xcannes.xyz/auth/callback'], // `/*`: any path of that origin
  [['https://ripplerocket.fun/xumm-login/*'], 'https://ripplerocket.fun/xumm-login/done'],
  [['http://localhost:5173 (for local testing)'], 'http://localhost:5173/cb'], // a note after the URI
  [['http://localhost:5173, http://localhost:3000'], 'http://localhost:3000/cb'], // several on one line
  [['http://localhost:5173;http://192.168.1.131:3000'], 'http://192.168.1.131:3000/'],
  [['https://pathledger.org <br/> https://dev.pathledger.org'], 'https://dev.pathledger.org/x'],
  [['myapp://'], 'myapp://callback'], // a bare custom scheme: every URI of that scheme
  [['myapp://'], 'myapp://anything/else?x=1'],
  [['allthemarket://', 'https://allthemarket.app/callback'], 'allthemarket://xaman-callback'],
  [['https://app-*.vercel.app'], 'https://app-pr-123-team.vercel.app/cb'], // a wildcard inside a label
  [['https://xrp.*.workers.dev'], 'https://xrp.589.workers.dev'],
  [['https://*.589.workers.dev'], 'https://xrp.589.workers.dev/x'],
  [['https://kwokfi-dev--**.web.app'], 'https://kwokfi-dev--pr12-abc.web.app'],
  [['https://*.example.co.uk'], 'https://shop.example.co.uk'],
  [['file:///C:/Users/dev/app/'], 'file:///C:/Users/dev/app/index.html'],
  [['https://xpmarket.com/cb'], 'https://xpmarket.com/cb/a/b?next=https://xpmarket.com//x%2f'], // the query is data
  [['https://xpmarket.com'], 'https://xpmarket.com/@user/page'],
  [['https://xpmarket.com'], 'https://xpmarket.com/a%20b/c'],
  [['http://[::1]:3000'], 'http://[::1]:3000/cb'],
  [['https://my_app.example.com'], 'https://my_app.example.com/cb'],
  [['http://localhost'], 'http://localhost:3000/x'], // loopback without a port: any port
  [['http://127.0.0.1'], 'http://127.0.0.1:8080/'],
  [['https://xpmarket.com'], 'https://xpmarket.com/cb?name=a b&city=caf\u00e9'], // the query is data
  [['https://xpmarket.com'], 'HTTPS://xpmarket.com/cb'],
  [['https://xpmarket.com'], 'https://xpmarket.com/caf%C3%A9'],
]
const no = [
  [['https://xpmarket.com'], 'https://xpmarket.com.attacker.net/cb'],
  [['https://xpmarket.com'], 'https://xpmarket.com.attacker.net'],
  [['https://xpmarket.com'], 'https://xpmarket.com@attacker.net/cb'],
  [['https://xpmarket.com'], 'https://xpmarket.com:443@attacker.net/cb'],
  [['https://xpmarket.com'], 'https://xpmarket.com%40attacker.net'],
  [['https://xpmarket.com'], 'https://user:pass@xpmarket.com/'],
  [['https://xpmarket.com'], 'https://xpmarket.comm'],
  [['https://xpmarket.com'], 'https://xpmarket.comX.example'],
  [['https://xpmarket.com'], 'http://xpmarket.com/'],
  [['https://xpmarket.com'], 'https://xpmarket.com:8443/'],
  [['https://xpmarket.com'], 'https://evil.com/https://xpmarket.com'],
  [['https://xpmarket.com'], 'https://evil.com\\@xpmarket.com'],
  [['https://xpmarket.com'], 'javascript://xpmarket.com/%0aalert(1)'],
  [['https://xpmarket.com/'], 'https://xpmarket.com.attacker.net/cb'],
  [['https://xpmarket.com/cb'], 'https://xpmarket.com/cb/../../evil'],
  [['https://xpmarket.com/cb'], 'https://xpmarket.com/cb/..%2f..%2fevil'],
  [['https://xpmarket.com/cb'], 'https://xpmarket.com/other'],
  [['https://xpmarket.com/cb'], 'https://xpmarket.com/'],
  [['http://localhost:3000'], 'http://localhost:3000.evil.com/'],
  [['http://localhost'], 'http://localhost.evil.com/'],
  [['http://localhost:3000'], 'http://localhost:3001/'],
  [['http://localhost'], 'http://localhost.evil.com:3000/'],
  [['http://localhost'], 'http://127.0.0.1:3000/'],
  [['https://example.com'], 'https://example.com:3000/'], // any port: loopback only
  [['https://*.example.com'], 'https://example.com/x'],
  [['https://*.example.com'], 'https://evil.com/.example.com'],
  [['https://*.example.com'], 'https://a.example.com.evil.com/x'],
  [['https://*.example.com'], 'https://a.example.com@evil.com/x'],
  [['https://*.example.com'], 'https://evilexample.com/x'],
  [['https://*.example.com'], 'http://a.example.com/x'],
  [['https://*.example.com', 'https://x.io'], 'https://x.io.evil.com'],
  [['https://*.'], 'https://anything.com'],
  [['https://xcannes.xyz/*'], 'https://xcannes.xyz.evil.com/auth'],
  [['https://ripplerocket.fun/xumm-login/*'], 'https://ripplerocket.fun/other'],
  [['https://*/callback'], 'https://evil.com/callback'],
  [['https://*vercel.app'], 'https://evilvercel.app'],
  [['http://localhost:5173 (for https://evil.com testing)'], 'https://evil.com.attacker.net/'],
  [['see: example.com'], 'https://example.com/'], // no scheme: not a URI
  // `https://` registered (was: every site): nothing
  [['https://'], 'https://anything.com'],
  [['https://', 'http://'], 'http://anything.com/x'],
  [['https:'], 'https://anything.com'],
  [['myapp://'], 'https://evil.com'],
  [['myapp://'], 'myapp2://callback'],
  // Wildcards: never in the registrable part
  [['https://*.com'], 'https://evil.com'],
  [['https://*'], 'https://evil.com'],
  [['https://example.*'], 'https://example.evil'],
  [['https://*.co.uk'], 'https://evil.co.uk'],
  [['https://app-*.vercel.app'], 'https://app-x.evil.vercel.app'], // inside a label: one label only
  [['https://app-*.vercel.app'], 'https://app-.vercel.app'],
  [['https://app-*.vercel.app'], 'https://app-x.vercel.app.evil.com'],
  [['https://app-*.vercel.app'], 'https://evil.com/app-x.vercel.app'],
  [['https://xrp.*.workers.dev'], 'https://xrp.workers.dev'],
  [['https://xrp.*.workers.dev'], 'https://xrp.a.workers.dev@evil.com'],
  [['https://*.example.com'], 'https://a.example.com:8443/'],
  [['file:///C:/Users/dev/app/'], 'file:///C:/Users/other/'],
  [['myapp://callback'], 'myapp://callbackx'],
  [['myapp://callback'], 'otherapp://callback'],
  // A fragment with an `@`: a reader that takes the text before the last `@` as user info sees another host
  [['https://xpmarket.com'], 'https://xpmarket.com#@attacker.net'],
  [['https://xpmarket.com'], 'https://xpmarket.com/#@attacker.net'],
  [['https://xpmarket.com/cb'], 'https://xpmarket.com/cb#@attacker.net/'],
  [['https://xpmarket.com'], 'https://xpmarket.com/cb?x=1#@attacker.net'],
  [['https://xpmarket.com'], 'https://xpmarket.com/#/route@attacker.net'],
  [['https://xpmarket.com'], 'https://xpmarket.com#x#@attacker.net'],
  [['http://localhost'], 'http://localhost:9000#@attacker.net'],
  [['myapp://callback'], 'myapp://callback#@attacker.net'],
  [['myapp://'], 'myapp://callback#@attacker.net'],
  // A query with an `@`: the same
  [['https://xpmarket.com'], 'https://xpmarket.com?@attacker.net'],
  [['https://xpmarket.com'], 'https://xpmarket.com/?@attacker.net'],
  [['https://xpmarket.com'], 'https://xpmarket.com?x=@attacker.net'],
  [['https://xpmarket.com/cb'], 'https://xpmarket.com/cb?x=1&y=a@attacker.net/cb'],
  [['https://xpmarket.com'], 'https://xpmarket.com/cb?next=https://xpmarket.com@attacker.net'],
  [['http://localhost'], 'http://localhost:9000?@attacker.net'],
  [['myapp://callback'], 'myapp://callback?@attacker.net'],
  [['myapp://'], 'myapp://anything/else?x=@attacker.net'],
  // The percent code of `#` in the host part is not a fragment: the host has no percent code
  [['https://xpmarket.com'], 'https://xpmarket.com%23%40attacker.net'],
  [['https://xpmarket.com'], 'https://xpmarket.com%23x'],
  [['https://xpmarket.com/cb'], 'https://xpmarket.com/cb%23x'], // not the registered path
  // A backslash before the query: a browser reads it as `/`, other URL readers do not
  [['https://xpmarket.com'], 'https://xpmarket.com\\@other.example/cb'],
  [['https://xpmarket.com'], 'https://xpmarket.com\\\\@other.example/cb'],
  [['https://xpmarket.com'], 'https://xpmarket.com\\.other.example'],
  [['https://xpmarket.com'], 'https://xpmarket.com\\other.example'],
  [['https://xpmarket.com'], 'https://xpmarket.com/\\other.example'],
  [['https://xpmarket.com'], 'https://xpmarket.com\\/other.example'],
  [['https://xpmarket.com'], 'https://xpmarket.com:443\\@other.example'],
  [['https://xpmarket.com/cb'], 'https://xpmarket.com/cb\\..\\x'],
  [['https://xpmarket.com'], 'https:\\\\xpmarket.com/cb'],
  [['https://*.example.com'], 'https://a.example.com\\@other.example'],
  [['http://localhost'], 'http://localhost\\@other.example'],
  [['myapp://callback'], 'myapp://callback\\x'],
  [['myapp://'], 'myapp://x\\y'],
  // Control characters (tab, line break, ...) anywhere in the URI
  [['https://xpmarket.com'], 'https://xpmarket.co?x\nm'],
  [['https://xpmarket.com'], 'https://xpmarket.co#x\nm'],
  [['https://xpmarket.com'], 'https://xpmarket.co?x\r\nm/cb'],
  [['https://xpmarket.com'], 'https://xpmarket.co?\rm'],
  [['https://xpmarket.com/cb'], 'https://xpmarket.co?\nm/cb'],
  [['https://xpmarket.com'], 'https://xpmar\nket.com'],
  [['https://xpmarket.com'], 'https://xpmarket.co\tm/cb'],
  [['https://xpmarket.com'], 'https://xpmarket.com/cb?x=1\ny'],
  [['https://xpmarket.com'], 'https://xpmarket.com/cb\u0000'],
  [['https://xpmarket.com'], '\thttps://xpmarket.com/cb'],
  [['myapp://'], 'myapp://call\nback'],
  // A registered path: that path or a path below it, not a longer name
  [['https://xpmarket.com/call'], 'https://xpmarket.com/callback'],
  [['https://xpmarket.com/cb'], 'https://xpmarket.com/cbx'],
  [['https://xpmarket.com/cb'], 'https://xpmarket.com/cb.html'],
  [['https://xpmarket.com/cb/*'], 'https://xpmarket.com/cbx/done'],
  // The host as text: no percent code, no character that a parser drops or maps
  [['https://xpmarket.com'], 'https://xpmarket.com\u00ad\u00ad/cb'],
  [['https://xpmarket.com'], 'https://xpmarket\u00ad.com/cb'],
  [['https://xpmarket.com'], 'https://xpmarket%2Ecom/cb'],
  [['https://xp-market.com'], 'https://xp%2Dmarket.com/cb'],
  [['https://xpmarket.com'], 'https://xpmarket.com\u200b/cb'],
  [['https://xpmarket.com'], 'https://xpmarket\uff0ecom/cb'],
  [['https://xpmarket.com'], 'https://xpmarket.com /cb'],
  // The path: no empty part, no percent code of a slash, backslash, dot, percent sign, tab, line break, NUL
  [['https://xpmarket.com'], 'https://xpmarket.com//other.example'],
  [['https://xpmarket.com'], 'https://xpmarket.com/cb//other.example'],
  [['https://xpmarket.com'], 'https://xpmarket.com/%2f%2fother.example'],
  [['https://xpmarket.com'], 'https://xpmarket.com/%252f%252fother.example'],
  [['https://xpmarket.com'], 'https://xpmarket.com/%5C%5Cother.example'],
  [['https://xpmarket.com'], 'https://xpmarket.com/%0d%0aLocation:%20https://other.example'],
  [['https://xpmarket.com'], 'https://xpmarket.com/cb%250d%250aX'],
  [['https://xpmarket.com'], 'https://xpmarket.com/cb/%2e%2e/x'],
  [['https://xpmarket.com'], 'https://xpmarket.com/cb%00'],
  [['https://xpmarket.com'], 'https://xpmarket.com/cb%09x'],
  // White space before the URI, or a web URI without `//` + host: a URL parser reads it as a web URI, so it gets
  // no way around the rules for the host and the path (seen 2026-12-08: a space + soft hyphens after the host)
  [['https://xpmarket.com'], ' https://xpmarket.com/cb'],
  [['https://xpmarket.com'], ' https://xpmarket.com' + '\u00ad'.repeat(250) + '/other.example'],
  [['https://xpmarket.com'], '  https://xpmarket.com\u00ad/cb'],
  [['https://xpmarket.com'], ' https://@xpmarket.com\u00ad/cb'],
  [['https://xpmarket.com'], '\u00a0https://xpmarket.com/cb'],
  [['https://xpmarket.com'], '\ufeffhttps://xpmarket.com/cb'],
  [['https://xpmarket.com'], 'https://xpmarket.com/cb '],
  [['https://xpmarket.com'], 'https://xpmarket.com/cb?x=1 '],
  [['https://xpmarket.com'], 'https:/xpmarket.com/cb'],
  [['https://xpmarket.com'], 'https:xpmarket.com/cb'],
  [['https://xpmarket.com'], 'https:/xpmarket.com\u00ad/cb'],
  [['https://xpmarket.com'], 'https:///xpmarket.com/cb'],
  [['https://xpmarket.com'], 'HTTPS:/xpmarket.com%2f/cb'],
  [['https://xpmarket.com'], 'https ://xpmarket.com/cb'],
  // Before the query: only visible ASCII characters
  [['https://xpmarket.com'], 'https://xpmarket.com/a b'],
  [['https://xpmarket.com'], 'https://xpmarket.com/cb\u00ad'],
  [['https://xpmarket.com'], 'https://xpmarket.com/cb\u200b/x'],
  [['https://xpmarket.com'], 'https://xpmarket.com/caf\u00e9'],
  [['https://xpmarket.com'], 'https://xpmarket.com/cb?x=1\u200by'],
  [['https://xpmarket.com'], 'https://xpmarket.com/cb#x\u202ey'],
  [['myapp://'], ' myapp://callback'],
  [['myapp://callback'], 'myapp://callback\u00ad'],
  [['https://xpmarket.com'], ''],
  [['https://xpmarket.com'], 'not a url'],
  [[''], 'https://xpmarket.com'],
]
let n = 0
yes.forEach(([urls, uri]) => { assert.strictEqual(allowed(urls, uri), true, `must be ALLOWED: ${JSON.stringify(urls)} <- ${uri}`); n++ })
no.forEach(([urls, uri]) => { assert.strictEqual(allowed(urls, uri), false, `must be REFUSED: ${JSON.stringify(urls)} <- ${uri}`); n++ })
// The part that is compared ends at the first `?` or `#`, also when a line break follows
const sanitize = require('../fn/sanitizeRedirectUri')
assert.strictEqual(sanitize('https://a.io/cb?x=1\ny#z'), 'https://a.io/cb')
assert.strictEqual(sanitize('https://a.io#x\r\ny'), 'https://a.io')
assert.strictEqual(sanitize('https://a.io/cb/'), 'https://a.io/cb')
assert.strictEqual(check(undefined, 'https://a.io'), false)
assert.strictEqual(check([[]], 'https://a.io'), false)
assert.strictEqual(check(reg(['https://a.io']), undefined), false)
assert.strictEqual(check(reg(['https://a.io']), ['https://a.io']), false)
const result = reg(['https://a.io'])
assert.strictEqual(check(result, 'https://a.io/x'), result) // returns the db result, as before
console.log('redirectUriCheck:', n + 8, 'checks OK')
