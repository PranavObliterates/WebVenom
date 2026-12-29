const test=require('node:test')
const assert=require('node:assert/strict')
const html=require('node:fs').readFileSync('docs/review.html','utf8')
const compare=require('node:vm').runInNewContext(html.split('<script>')[1].split('</script>')[0]+';compare')
const x={rule_id:'A',severity:'LOW',line:1}
const report=(...findings)=>({app_name:'demo',scan_modes:['static'],owasp_edition:2025,incomplete:false,summary:{total_issues:findings.length},findings})
test('preserve duplicates and distinguish line changes',()=>{
  const rows=compare(report(x,x),report(x,{...x,line:2}))
  assert.deepEqual(Array.from(rows,r=>r[0]),['Unchanged','New','No longer reported'])
})
test('reject incomplete, mismatched or inconsistent inputs',()=>{
  for(const patch of [{incomplete:true},{app_name:'other'},{scan_modes:[]},{owasp_edition:2021},{summary:{total_issues:1}}])
    assert.throws(()=>compare(report(),{...report(),...patch}))
})
test('empty reports',()=>assert.equal(compare(report(),report()).length,0))
