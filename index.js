/**
 * dsh-ssh-persistent 的 Host 半部分。
 *
 * 两件事：
 * 1. 把仓库根目录当作技能目录注册给 `ctx.skills`，模型仍通过 Bash 使用
 *    `ssh-mux.sh`；技能正文在每次加载时现读，改文档不用重载插件。
 * 2. 给设置页提供一条 `/api/ssh-persistent` 路由，读写主机配置全部转给
 *    `ssh-mux.py`，不在 JavaScript 里重复解析 hosts.conf。
 */

import { spawn } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

export const name = 'dsh-ssh-persistent'
export const inject = ['connection', 'skills']

const ROOT = fileURLToPath(new URL('./', import.meta.url))
const SCRIPT = join(ROOT, 'ssh-mux.py')
const ROUTE = '/api/ssh-persistent'
const SKILL_FILE = join(ROOT, 'SKILL.md')
const PROVIDER = 'ssh-persistent-bundle'
const MAX_OUTPUT = 8 * 1024 * 1024
const ALIAS_PATTERN = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}$/

export function apply(ctx) {
  const children = new Set()

  ctx.effect(() => () => {
    for (const child of children) {
      try {
        child.kill()
      } catch {
        // 进程可能已经退出
      }
    }
    children.clear()
  })

  ctx.effect(() => ctx.skills.registerProvider(() => ({
    name: PROVIDER,
    async list() {
      try {
        const text = readFileSync(SKILL_FILE, 'utf8')
        return { candidates: [candidateOf(text)], complete: true }
      } catch {
        // 文件暂时读不到时报告不完整，下次再试
        return { candidates: [], complete: false }
      }
    },
    async get(candidate) {
      const text = readFileSync(SKILL_FILE, 'utf8')
      const { locator, ...summary } = candidate
      return { ...summary, content: bodyOf(text) }
    },
  })))

  ctx.effect(() => ctx.connection.fetch.register({
    path: ROUTE,
    methods: ['POST'],
    requestBody: 'buffered',
    async fetch(request) {
      let payload
      try {
        payload = await request.json()
      } catch {
        return reply({ ok: false, error: '请求体不是合法的 JSON' })
      }
      try {
        return reply({ ok: true, data: await handle(payload) })
      } catch (error) {
        return reply({ ok: false, error: messageOf(error) })
      }
    },
  }))

  async function handle(payload) {
    if (payload === null || typeof payload !== 'object') {
      throw new Error('请求体必须是对象')
    }
    const action = typeof payload.action === 'string' ? payload.action : ''
    switch (action) {
      case 'state':
        return await runJson(['state'], 30000)
      case 'add': {
        const alias = aliasOf(payload.alias)
        return await runText(['host', 'add', alias, ...connectionArgs(payload)])
      }
      case 'edit': {
        const alias = aliasOf(payload.alias)
        return await runText(['host', 'edit', alias, ...connectionArgs(payload), ...editFlags(payload)])
      }
      case 'remove': {
        const alias = aliasOf(payload.alias)
        return await runText(['host', 'remove', alias])
      }
      case 'connect': {
        const alias = aliasOf(payload.alias)
        const args = ['connect', alias]
        if (typeof payload.session === 'string' && payload.session !== '') {
          args.push('--session', sessionOf(payload.session))
        }
        return await runText(args, 180000)
      }
      case 'disconnect': {
        if (payload.all === true) return await runText(['exit', '--all'])
        const alias = aliasOf(payload.alias)
        return await runText(['exit', alias])
      }
      case 'install-paramiko':
        return await installParamiko()
      default:
        throw new Error(`未知操作: ${action || '(空)'}`)
    }
  }

  /** 用当前解析到的 Python 安装 Paramiko；只允许这几条固定命令。 */
  async function installParamiko() {
    try {
      return await runPipWithUserRetry()
    } catch (error) {
      if (!/no module named pip/i.test(messageOf(error))) throw error
      // 部分发行版自带的 Python 没装 pip，先用标准库的 ensurepip 补齐
      await execute(['-m', 'ensurepip', '--upgrade'], 180000)
      return await runPipWithUserRetry()
    }
  }

  /** 系统目录不可写或发行版标记为 externally-managed 时改用 `--user` 重试一次；
   * 虚拟环境里 pip 拒绝 `--user`，此时直接抛出原错误。 */
  async function runPipWithUserRetry() {
    try {
      return await runPip(false)
    } catch (error) {
      if (!isPermissionError(error) || (await inVenv())) throw error
      return await runPip(true)
    }
  }

  /** 当前 Python 是否运行在虚拟环境（sys.prefix 与 base_prefix 不同）。 */
  async function inVenv() {
    try {
      const result = await execute(
        ['-c', 'import sys; print(int(sys.prefix != getattr(sys, "base_prefix", sys.prefix)))'],
        15000,
      )
      return result.stdout.trim() === '1'
    } catch {
      return false
    }
  }

  async function runPip(user) {
    const args = ['-m', 'pip', 'install', '--disable-pip-version-check', '--no-input']
    if (user) args.push('--user')
    args.push('paramiko')
    return await execute(args, 300000)
  }

  function isPermissionError(error) {
    return /permission|denied|externally-managed/i.test(messageOf(error))
  }

  /** Host 与 ssh-mux 之间的进程调用，不经过 shell 解释。 */
  async function run(argv, timeoutMs = 30000) {
    return await execute([SCRIPT, ...argv], timeoutMs)
  }

  async function execute(tail, timeoutMs) {
    const python = await resolvePython()
    return await new Promise((resolve, reject) => {
      const child = spawn(python.command, [...python.args, ...tail], {
        cwd: ROOT,
        env: process.env,
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'],
      })
      children.add(child)
      let stdout = ''
      let stderr = ''
      let timedOut = false
      let settled = false

      const finish = (error, value) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        children.delete(child)
        if (error) reject(error)
        else resolve(value)
      }

      const timer = setTimeout(() => {
        timedOut = true
        try {
          child.kill()
        } catch {
          // 忽略
        }
        finish(new Error(`执行超时（${Math.round(timeoutMs / 1000)} 秒）`))
      }, timeoutMs)

      const collect = (chunk) => {
        if (stdout.length >= MAX_OUTPUT) return
        stdout += chunk.toString('utf8').slice(0, MAX_OUTPUT - stdout.length)
      }
      child.stdout.on('data', collect)
      child.stderr.on('data', (chunk) => {
        if (stderr.length < 65536) stderr += chunk.toString('utf8')
      })
      child.on('error', (error) => finish(new Error(`无法启动 Python: ${error.message}`)))
      child.on('close', (code, signal) => {
        if (timedOut) return
        if (code === 0) {
          finish(null, { stdout, stderr })
          return
        }
        const detail = (stderr || stdout).trim().slice(0, 4000)
        finish(new Error(detail || `ssh-mux 退出码 ${code}${signal ? `（信号 ${signal}）` : ''}`))
      })
    })
  }

  async function runText(argv, timeoutMs) {
    const result = await run(argv, timeoutMs)
    return { message: result.stdout.trim() || '完成' }
  }

  async function runJson(argv, timeoutMs) {
    const result = await run(argv, timeoutMs)
    try {
      return JSON.parse(result.stdout)
    } catch {
      throw new Error('ssh-mux 返回的内容不是 JSON')
    }
  }
}

function candidateOf(text) {
  const meta = frontmatterOf(text)
  if (!meta.name || !meta.description) {
    throw new Error('SKILL.md 缺少 name 或 description')
  }
  return {
    name: meta.name,
    description: meta.description,
    ...(meta.whenToUse ? { whenToUse: meta.whenToUse } : {}),
    source: 'bundled',
    provider: PROVIDER,
    rank: 0,
    path: SKILL_FILE,
    locator: { file: SKILL_FILE },
    invocation: { modelInvocable: true, userInvocable: true },
    resourceBase: { kind: 'directory', path: ROOT },
  }
}

function frontmatterOf(text) {
  const match = /^---\r?\n([\s\S]*?)\r?\n---\r?\n?/.exec(text)
  if (!match) return {}
  const meta = {}
  for (const line of match[1].split(/\r?\n/)) {
    const field = /^([A-Za-z][\w-]*):\s*(.*)$/.exec(line)
    if (!field) continue
    let value = field[2].trim()
    if (
      (value.startsWith('"') && value.endsWith('"'))
      || (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1)
    }
    meta[field[1]] = value
  }
  return meta
}

function bodyOf(text) {
  return text
    .replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n?/, '')
    .replace(/^(?:[ \t]*\r?\n)+/, '')
}

function reply(value) {
  return new Response(JSON.stringify(value), {
    status: 200,
    headers: { 'content-type': 'application/json; charset=utf-8' },
  })
}

function messageOf(error) {
  return error instanceof Error ? error.message : String(error)
}

function aliasOf(value) {
  if (typeof value !== 'string' || !ALIAS_PATTERN.test(value) || value.includes('..')) {
    throw new Error('主机别名格式不正确')
  }
  return value
}

function sessionOf(value) {
  if (!/^[A-Za-z0-9_-]{1,32}$/.test(value)) throw new Error('会话名格式不正确')
  return value
}

function portOf(value) {
  const port = typeof value === 'string' ? Number(value) : value
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('端口必须是 1-65535 的整数')
  }
  return String(port)
}

/** 把表单字段翻译成 `host add` / `host edit` 的参数。 */
function connectionArgs(payload) {
  const args = []
  const push = (flag, value, trim = true) => {
    if (value === undefined || value === null) return
    const text = trim ? String(value).trim() : String(value)
    if (text === '') return
    args.push(flag, text)
  }

  push('--host', payload.host)
  if (payload.port !== undefined && payload.port !== null && payload.port !== '') {
    args.push('--port', portOf(payload.port))
  }
  push('--user', payload.user)
  if (payload.password !== undefined && payload.password !== null) {
    args.push('--password', String(payload.password))
  }
  push('--via', payload.via)
  push('--via-mode', payload.viaMode)
  push('--routing', payload.routing)
  push('--staging', payload.staging)

  const proxy = payload.proxy
  if (proxy !== undefined && proxy !== null) {
    if (typeof proxy !== 'object') throw new Error('代理字段格式不正确')
    push('--proxy', proxy.kind)
    push('--proxy-host', proxy.host)
    if (proxy.port !== undefined && proxy.port !== null && proxy.port !== '') {
      args.push('--proxy-port', portOf(proxy.port))
    }
    push('--proxy-user', proxy.user)
    if (proxy.password !== undefined && proxy.password !== null) {
      args.push('--proxy-password', String(proxy.password))
    }
  }
  return args
}

function editFlags(payload) {
  const flags = []
  if (payload.clearPassword === true) flags.push('--clear-password')
  if (payload.noVia === true) flags.push('--no-via')
  if (payload.clearProxy === true) flags.push('--clear-proxy')
  if (payload.noStaging === true) flags.push('--no-staging')
  if (payload.noRouting === true) flags.push('--no-routing')
  return flags
}

let pythonPromise

function resolvePython() {
  if (pythonPromise === undefined) pythonPromise = detectPython()
  return pythonPromise
}

async function detectPython() {
  const candidates = process.platform === 'win32'
    ? [
        { command: 'python', args: [] },
        { command: 'py', args: ['-3'] },
        { command: 'python3', args: [] },
      ]
    : [
        { command: 'python3', args: [] },
        { command: 'python', args: [] },
      ]
  for (const candidate of candidates) {
    if (await canRun(candidate)) return candidate
  }
  const minimum = process.platform === 'win32' ? '3.10' : '3.7'
  throw new Error(`未找到可用的 Python，请安装 Python ${minimum} 或更新版本并加入 PATH`)
}

function canRun(candidate) {
  return new Promise((resolve) => {
    let settled = false
    const child = spawn(candidate.command, [...candidate.args, '--version'], {
      windowsHide: true,
      stdio: 'ignore',
    })
    const finish = (ok) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      try {
        child.kill()
      } catch {
        // 忽略
      }
      resolve(ok)
    }
    const timer = setTimeout(() => finish(false), 5000)
    child.on('error', () => finish(false))
    child.on('close', (code) => finish(code === 0))
  })
}
