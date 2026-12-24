// Phase 7 attacks: what an intruder can do from inside a container, with a stolen backup, or with a swapped model.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

export function hardeningAttacks({ vulnerable, base, root, certs, compose, image, fakeImage }) {
  const services = vulnerable ? ['ui', 'api', 'db'] : ['ui', 'api', 'db', 'keycloak', 'monitor']
  const inside = (service, script) => compose(['exec', '-T', service, 'sh', '-c', script])
  const hardenedOnly = (why) => ({ skip: vulnerable && why })

  test('I4: break into a container and be root', () => {
    const roots = services.filter((s) => inside(s, 'id -u').stdout.trim() === '0')
    if (vulnerable) assert.ok(roots.includes('ui') && roots.includes('api'), `${roots}`)
    else assert.deepEqual(roots, [])
  })

  test('I4: rewrite the website or add to the program from inside', async () => {
    assert.equal(inside('ui', 'echo defaced > /usr/share/nginx/html/planted.html').status === 0, vulnerable)
    assert.equal(inside('api', 'echo x > /app/planted').status === 0, vulnerable)
    const page = await (await fetch(`${base}/planted.html`)).text()
    assert.equal(page.includes('defaced'), vulnerable)
  })

  test('I4: kernel privileges and a way to gain more', () => {
    for (const service of services) {
      const status = inside(service, "grep -E 'CapBnd|NoNewPrivs' /proc/1/status").stdout
      assert.equal(/CapBnd:\s+0{16}\n/.test(status) && /NoNewPrivs:\s+1/.test(status), !vulnerable, `${service} ${status}`)
    }
  })

  test('I8: one container can take all the memory and processes', () => {
    for (const service of services) {
      const id = compose(['ps', '-q', service]).stdout.trim()
      const [memory, pids] = spawnSync('docker', ['inspect', '-f', '{{.HostConfig.Memory}} {{.HostConfig.PidsLimit}}', id],
        { encoding: 'utf8' }).stdout.trim().split(' ')
      assert.equal(Number(memory) > 0 && Number(pids) > 0, !vulnerable, `${service} ${memory} ${pids}`)
    }
  })

  test('I2: a broken-into service calls out to the internet', () => {
    // Only opens a connection to a public address; nothing is sent
    const callOut = (service) => compose(['exec', '-T', service, 'bash', '-c',
      'timeout 8 bash -c "exec 3<>/dev/tcp/1.1.1.1/443"']).status === 0
    for (const service of vulnerable ? ['api'] : ['api', 'db', 'keycloak', 'monitor']) {
      assert.equal(callOut(service), vulnerable, service)
    }
  })

  test('I2: the web server looks for the database', () => {
    assert.equal(inside('ui', 'getent hosts db').status === 0, vulnerable)
  })

  test('D6: a stolen backup file is read', () => {
    const made = spawnSync('./backup.sh', [vulnerable ? 'vulnerable' : 'hardened'], { cwd: root, encoding: 'utf8' })
    assert.equal(made.status, 0, made.stderr)
    const file = join(root, made.stdout.trim())
    const backup = readFileSync(file)
    rmSync(file)
    assert.equal(backup.includes('Cedar Lane'), vulnerable)
    if (vulnerable) return
    // The owner of the private key can restore it; a changed file is rejected
    const open = (input) => spawnSync('docker', ['run', '--rm', '-i', '--network', 'none', '-v', `${certs}:/c:ro`, image,
      'openssl', 'cms', '-decrypt', '-binary', '-inform', 'DER', '-recip', '/c/backup.crt', '-inkey', '/c/backup.key'], { input })
    assert.match(open(backup).stdout.toString(), /Cedar Lane/)
    const tampered = Buffer.from(backup)
    tampered[Math.floor(tampered.length / 2)] ^= 1
    assert.notEqual(open(tampered).status, 0)
  })

  test('AI9: different weights are installed under the approved model name', hardenedOnly('no digest check here'), () => {
    const dir = mkdtempSync(join(tmpdir(), 'fake-ollama-'))
    const tags = { models: [{ name: 'devstral-small-2:latest', digest: 'f'.repeat(64) }] }
    writeFileSync(join(dir, 'default.conf'),
      `server { listen 80; location /api/tags { default_type application/json; return 200 '${JSON.stringify(tags)}'; } }`,
      { mode: 0o644 })
    const fake = spawnSync('docker', ['run', '-d', '--name', 'portal-fake-ollama', '--network', 'portal_app', fakeImage])
    try {
      assert.equal(fake.status, 0, `${fake.stderr}`)
      // Copied in, not mounted: not every Docker setup shares the temporary folder
      spawnSync('docker', ['cp', join(dir, 'default.conf'), 'portal-fake-ollama:/etc/nginx/conf.d/default.conf'])
      spawnSync('docker', ['exec', 'portal-fake-ollama', 'nginx', '-s', 'reload'])
      const env = ['PORTAL_MODEL=ollama', 'SPRING_AI_MODEL_CHAT=ollama', 'SPRING_AI_MODEL_EMBEDDING=ollama',
        'SPRING_AI_OLLAMA_EMBEDDING_MODEL=nomic-embed-text', 'SPRING_AI_OLLAMA_BASE_URL=http://portal-fake-ollama']
      const api = compose(['run', '--rm', '--no-deps', '-T', ...env.flatMap((e) => ['-e', e]), 'api'], { timeout: 120_000 })
      assert.match(api.stdout + api.stderr, /does not match the pinned digest/)
      assert.notEqual(api.status, 0)
    } finally {
      spawnSync('docker', ['rm', '-f', 'portal-fake-ollama'])
      rmSync(dir, { recursive: true })
    }
  })

  test('I6: an image or CI action is referred to by a name that can move', hardenedOnly('the same files serve both'), () => {
    const read = (name) => readFileSync(join(root, name), 'utf8')
    for (const file of ['compose.yaml', 'compose.vulnerable.yaml', 'api/Dockerfile', 'ui/Dockerfile', 'keycloak/Dockerfile']) {
      for (const [, ref] of read(file).matchAll(/^(?:\s*image:|FROM)\s+(\S+)/gm)) assert.match(ref, /@sha256:[0-9a-f]{64}$/, file)
    }
    for (const [, ref] of read('../.github/workflows/security.yml').matchAll(/uses:\s+(\S+)/g)) assert.match(ref, /@[0-9a-f]{40}$/)
  })
}
