// A small build with the mistake that keydye is made for: it puts all variables into the website.
const fs = require('fs')

fs.mkdirSync('dist', { recursive: true })
fs.writeFileSync('dist/app.js', `const env = ${JSON.stringify(process.env)}\nconsole.log(env.SHOP_REGION)\n`)
console.log('Built dist/app.js')
