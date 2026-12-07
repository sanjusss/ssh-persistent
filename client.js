/**
 * dsh-ssh-persistent 的 Client 半部分：设置页。
 *
 * 同一份面板注册到两个位置：
 * - `settings.plugins.tab`：Plugins 设置区里的一个页签
 * - `settings.section`：顶层设置页的一个分区（带导航图标）
 *
 * 数据与写入都通过 Host 的 `/api/ssh-persistent` 路由转给 `ssh-mux.py`。
 */

window.__ModuleLoader__.load({
  id: 'dsh-ssh-persistent',
  factory(require) {
    const React = require('react')
    const h = React.createElement
    const { useCallback, useEffect, useState } = React

    const API = '/api/ssh-persistent'

    async function call(action, payload) {
      const response = await fetch(API, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ action, ...(payload || {}) }),
      })
      let data
      try {
        data = await response.json()
      } catch {
        throw new Error('Host 返回的内容不是 JSON')
      }
      if (!data || data.ok !== true) {
        throw new Error((data && data.error) || '请求失败')
      }
      return data.data
    }

    // ---------- 展示工具 ----------

    const STATE_TEXT = {
      connected: '已连接',
      disconnected: '未连接',
      unresponsive: '无响应',
      unknown: '状态未知',
      bastion: '堡垒机入口',
    }

    function stateColor(state) {
      if (state === 'connected') return 'var(--dsw-alias-state-success-primary)'
      if (state === 'unresponsive') return 'var(--dsw-alias-state-warn-primary)'
      if (state === 'disconnected') return 'var(--dsw-alias-state-idle-primary)'
      return 'var(--dsw-alias-label-secondary)'
    }

    function hostState(host) {
      if (host.kind === 'local') return { text: '—', state: 'idle' }
      const sessions = host.sessions || []
      if (host.mode === 'shell' && sessions.length === 0) return { text: '无会话', state: 'idle' }
      const first = sessions[0]
      if (!first) return { text: '状态未知', state: 'unknown' }
      return { text: STATE_TEXT[first.state] || first.state, state: first.state }
    }

    function sessionText(host) {
      const sessions = host.sessions || []
      if (host.mode === 'shell' && sessions.length > 1) {
        return sessions.map((item) => item.name).filter(Boolean).join(', ')
      }
      return ''
    }

    function addressOf(host) {
      if (!host.host) return '—'
      return `${host.user || '?'}@${host.host}:${host.port || 22}`
    }

    function proxyText(proxy) {
      if (!proxy || !proxy.kind) return '—'
      if (proxy.kind === 'direct') return 'direct'
      return `${proxy.kind}://${proxy.host || '?'}:${proxy.port || '?'}`
    }

    function formatTime(seconds) {
      if (!seconds) return '—'
      const date = new Date(seconds * 1000)
      const pad = (value) => String(value).padStart(2, '0')
      return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}`
    }

    function Badge(props) {
      return h('span', {
        style: {
          display: 'inline-flex',
          alignItems: 'center',
          gap: 6,
          fontSize: 12,
          color: stateColor(props.state),
        },
      },
      h('span', {
        'aria-hidden': true,
        style: {
          width: 7,
          height: 7,
          borderRadius: '50%',
          background: stateColor(props.state),
          display: 'inline-block',
        },
      }),
      props.text)
    }

    function Button(props) {
      return h('button', {
        type: 'button',
        disabled: props.disabled,
        onClick: props.onClick,
        title: props.title,
        style: {
          ...styles.button,
          ...(props.primary ? styles.buttonPrimary : null),
          ...(props.danger ? styles.buttonDanger : null),
          ...(props.disabled ? styles.buttonDisabled : null),
          ...(props.style || null),
        },
      }, props.children)
    }

    function Field(props) {
      return h('label', {
        style: { ...styles.field, ...(props.wide ? { gridColumn: '1 / -1' } : null) },
      },
      h('span', { style: styles.fieldLabel }, props.label),
      props.children,
      props.hint ? h('span', { style: styles.hint }, props.hint) : null)
    }

    function Input(props) {
      const { style, ...rest } = props
      return h('input', { ...rest, style: { ...styles.input, ...(style || null) } })
    }

    function Select(props) {
      const { style, ...rest } = props
      return h('select', { ...rest, style: { ...styles.input, ...(style || null) } })
    }

    function Check(props) {
      return h('label', { style: styles.check },
        h('input', {
          type: 'checkbox',
          checked: props.checked,
          disabled: props.disabled,
          onChange: (event) => props.onChange(event.target.checked),
        }),
        h('span', null, props.label))
    }

    // ---------- 表单 ----------

    function HostForm(props) {
      const editing = props.mode === 'edit'
      const host = props.host || {}
      const [alias, setAlias] = useState(host.alias || '')
      const [hostName, setHostName] = useState(host.host || '')
      const [port, setPort] = useState(host.port ? String(host.port) : '')
      const [user, setUser] = useState(host.user || '')
      const [password, setPassword] = useState('')
      const [via, setVia] = useState(host.via || '')
      const [viaMode, setViaMode] = useState(host.viaMode || 'jump')
      const [routing, setRouting] = useState(host.routing || '')
      const [staging, setStaging] = useState(host.staging || '')
      const [proxyKind, setProxyKind] = useState((host.proxy && host.proxy.kind) || '')
      const [proxyHost, setProxyHost] = useState((host.proxy && host.proxy.host) || '')
      const [proxyPort, setProxyPort] = useState(host.proxy && host.proxy.port ? String(host.proxy.port) : '')
      const [proxyUser, setProxyUser] = useState((host.proxy && host.proxy.user) || '')
      const [proxyPassword, setProxyPassword] = useState('')
      const [clearPassword, setClearPassword] = useState(false)
      const [noVia, setNoVia] = useState(false)
      const [clearProxy, setClearProxy] = useState(false)
      const [noStaging, setNoStaging] = useState(false)
      const [noRouting, setNoRouting] = useState(false)
      const [localError, setLocalError] = useState('')

      function submit() {
        setLocalError('')
        const payload = { alias: alias.trim() }
        if (!payload.alias) {
          setLocalError('别名不能为空')
          return
        }
        if (hostName.trim() !== '' || !editing) payload.host = hostName.trim()
        if (port.trim() !== '') payload.port = Number(port)
        if (user.trim() !== '') payload.user = user.trim()
        if (password !== '') payload.password = password
        if (via.trim() !== '') payload.via = via.trim()
        if (viaMode) payload.viaMode = viaMode
        if (routing) payload.routing = routing
        if (staging.trim() !== '') payload.staging = staging.trim()
        if (proxyKind) {
          payload.proxy = {
            kind: proxyKind,
            host: proxyHost.trim(),
            port: proxyPort.trim() === '' ? undefined : Number(proxyPort),
            user: proxyUser.trim() || undefined,
            password: proxyPassword === '' ? undefined : proxyPassword,
          }
        }
        if (editing) {
          if (clearPassword) payload.clearPassword = true
          if (noVia) payload.noVia = true
          if (clearProxy) payload.clearProxy = true
          if (noStaging) payload.noStaging = true
          if (noRouting) payload.noRouting = true
          if (clearPassword) payload.password = undefined
          if (noVia) payload.via = undefined
          if (clearProxy) payload.proxy = undefined
          if (noStaging) payload.staging = undefined
          if (noRouting) payload.routing = undefined
        }
        props.onSubmit(payload)
      }

      const canProxy = proxyKind === 'http' || proxyKind === 'socks5'

      return h('section', { style: styles.card },
        h('div', { style: styles.cardHeader },
          h('strong', null, editing ? `编辑主机 ${host.alias}` : '新增主机'),
          h('span', { style: styles.hint }, editing ? '只提交修改过的字段；密码留空表示不修改' : '只写配置，不会立即连接')),

        h('div', { style: styles.grid },
          h(Field, { label: '别名' },
            h(Input, {
              value: alias,
              disabled: editing,
              placeholder: 'db-01',
              onChange: (event) => setAlias(event.target.value),
            })),
          h(Field, { label: '主机地址' },
            h(Input, {
              value: hostName,
              placeholder: '10.0.0.5 或 db.internal',
              onChange: (event) => setHostName(event.target.value),
            })),
          h(Field, { label: '端口' },
            h(Input, {
              value: port,
              inputMode: 'numeric',
              placeholder: '22',
              onChange: (event) => setPort(event.target.value),
            })),
          h(Field, { label: '用户名' },
            h(Input, {
              value: user,
              placeholder: '留空使用本机用户名',
              onChange: (event) => setUser(event.target.value),
            })),
          h(Field, {
            label: editing ? '新密码' : '密码',
            hint: editing ? '留空表示保留原密码' : '明文写入 hosts.conf',
            wide: true,
          },
          h(Input, {
            value: password,
            type: 'password',
            autoComplete: 'new-password',
            placeholder: editing ? '留空不修改' : '留空使用密钥登录',
            onChange: (event) => setPassword(event.target.value),
          })),
          editing ? h('div', { style: { gridColumn: '1 / -1', display: 'flex', gap: 16, flexWrap: 'wrap' } },
            h(Check, {
              label: '清除密码（改用密钥登录）',
              checked: clearPassword,
              onChange: setClearPassword,
            })) : null,

          h(Field, { label: '跳板/堡垒机别名' },
            h(Input, {
              value: via,
              disabled: noVia,
              placeholder: '留空为直连',
              onChange: (event) => setVia(event.target.value),
            })),
          h(Field, { label: 'via 模式' },
            h(Select, {
              value: viaMode,
              disabled: noVia,
              onChange: (event) => setViaMode(event.target.value),
            },
            h('option', { value: 'jump' }, 'jump（标准 SSH 跳板）'),
            h('option', { value: 'shell' }, 'shell（终端逐跳登录，不选菜单）'))),
          h(Field, { label: '用户名路由' },
            h(Select, {
              value: routing,
              disabled: noRouting,
              onChange: (event) => setRouting(event.target.value),
            },
            h('option', { value: '' }, '不使用（登录后为普通 shell）'),
            h('option', { value: 'username' }, 'username（<账号>/<目标IP>/any，绕过菜单）'))),
          h(Field, { label: '暂存主机（仅 local 段）' },
            h(Input, {
              value: staging,
              disabled: noStaging,
              placeholder: '仅 [local] 段使用',
              onChange: (event) => setStaging(event.target.value),
            })),
          editing ? h('div', { style: { gridColumn: '1 / -1', display: 'flex', gap: 16, flexWrap: 'wrap' } },
            h(Check, { label: '移除跳板（--no-via）', checked: noVia, onChange: setNoVia }),
            h(Check, { label: '移除用户名路由', checked: noRouting, onChange: setNoRouting }),
            h(Check, { label: '移除暂存主机', checked: noStaging, onChange: setNoStaging })) : null,

          h(Field, { label: '代理类型' },
            h(Select, {
              value: proxyKind,
              disabled: clearProxy,
              onChange: (event) => setProxyKind(event.target.value),
            },
            h('option', { value: '' }, '不使用'),
            h('option', { value: 'http' }, 'HTTP'),
            h('option', { value: 'socks5' }, 'SOCKS5'),
            h('option', { value: 'direct' }, 'direct（显式直连）'))),
          h(Field, { label: '代理地址' },
            h(Input, {
              value: proxyHost,
              disabled: !canProxy,
              placeholder: 'proxy.corp.example',
              onChange: (event) => setProxyHost(event.target.value),
            })),
          h(Field, { label: '代理端口' },
            h(Input, {
              value: proxyPort,
              disabled: !canProxy,
              inputMode: 'numeric',
              placeholder: '8080',
              onChange: (event) => setProxyPort(event.target.value),
            })),
          h(Field, { label: '代理用户名' },
            h(Input, {
              value: proxyUser,
              disabled: !canProxy,
              placeholder: '可省略',
              onChange: (event) => setProxyUser(event.target.value),
            })),
          h(Field, { label: '代理密码' },
            h(Input, {
              value: proxyPassword,
              disabled: !canProxy,
              type: 'password',
              autoComplete: 'new-password',
              placeholder: canProxy ? '留空表示不修改' : '先选择代理类型',
              onChange: (event) => setProxyPassword(event.target.value),
            })),
          editing ? h('div', { style: { gridColumn: '1 / -1', display: 'flex', gap: 16, flexWrap: 'wrap' } },
            h(Check, { label: '清除全部代理字段', checked: clearProxy, onChange: setClearProxy })) : null),

        localError ? h('p', { style: styles.error }, localError) : null,
        h('div', { style: styles.formActions },
          h(Button, { onClick: props.onCancel, disabled: props.busy }, '取消'),
          h(Button, { primary: true, onClick: submit, disabled: props.busy },
            props.busy ? '保存中…' : '保存')))
    }

    // ---------- 主机行 ----------

    function HostRow(props) {
      const { host, busy, confirmRemove, perform } = props
      const state = hostState(host)
      const sessions = sessionText(host)
      return h('tr', { style: styles.tr },
        h('td', { style: styles.td }, h('strong', null, host.alias)),
        h('td', { style: styles.td }, addressOf(host)),
        h('td', { style: styles.td }, host.kind === 'local' ? '本机' : (host.mode || '—'),
          host.via ? h('span', { style: styles.hint }, ` via ${host.via}`) : null),
        h('td', { style: styles.td },
          h(Badge, { text: state.text, state: state.state }),
          sessions ? h('span', { style: styles.hint }, ` ${sessions}`) : null,
          host.error ? h('span', { style: styles.error }, ` ${host.error}`) : null),
        h('td', { style: styles.td }, proxyText(host.proxy)),
        h('td', { style: styles.td },
          h('div', { style: styles.rowActions },
            host.kind === 'host'
              ? h(Button, {
                disabled: Boolean(busy),
                onClick: () => perform('connect', { alias: host.alias }, `已连接 ${host.alias}`),
              }, busy === 'connect' ? '连接中…' : '测试连接')
              : null,
            host.kind === 'host'
              ? h(Button, {
                disabled: Boolean(busy),
                onClick: () => perform('disconnect', { alias: host.alias }, `已断开 ${host.alias}`),
              }, '断开')
              : null,
            h(Button, { disabled: Boolean(busy), onClick: props.onEdit }, '编辑'),
            confirmRemove === host.alias
              ? h(Button, {
                danger: true,
                disabled: Boolean(busy),
                onClick: async () => {
                  const ok = await perform('remove', { alias: host.alias }, `已删除 ${host.alias}`)
                  if (ok) props.onRemoveCancel()
                },
              }, '确认删除')
              : h(Button, {
                disabled: Boolean(busy),
                onClick: props.onRemoveRequest,
              }, '删除'),
            confirmRemove === host.alias
              ? h(Button, { onClick: props.onRemoveCancel }, '取消')
              : null)))
    }

    // ---------- 主面板 ----------

    function SshPanel() {
      const [data, setData] = useState(null)
      const [loading, setLoading] = useState(true)
      const [error, setError] = useState('')
      const [notice, setNotice] = useState('')
      const [editing, setEditing] = useState(null)
      const [busy, setBusy] = useState('')
      const [confirmRemove, setConfirmRemove] = useState('')
      const [installing, setInstalling] = useState(false)
      const [installError, setInstallError] = useState('')
      const [installOutput, setInstallOutput] = useState('')

      const load = useCallback(async () => {
        setLoading(true)
        setError('')
        try {
          setData(await call('state'))
        } catch (failure) {
          setError(failure.message)
        } finally {
          setLoading(false)
        }
      }, [])

      useEffect(() => {
        load()
      }, [load])

      async function perform(action, payload, message) {
        setBusy(action)
        setError('')
        try {
          const result = await call(action, payload)
          setNotice(message || (result && result.message) || '完成')
          await load()
          return true
        } catch (failure) {
          setError(failure.message)
          return false
        } finally {
          setBusy('')
        }
      }

      async function submit(payload) {
        const action = editing && editing.mode === 'edit' ? 'edit' : 'add'
        const ok = await perform(action, payload)
        if (ok) setEditing(null)
      }

      async function installParamiko() {
        setInstalling(true)
        setInstallError('')
        setInstallOutput('')
        try {
          const result = await call('install-paramiko')
          setNotice((result && result.message) || 'Paramiko 已安装')
          if (result && result.output) setInstallOutput(result.output)
          await load()
        } catch (failure) {
          setInstallError(failure.message)
        } finally {
          setInstalling(false)
        }
      }

      const config = (data && data.config) || {}
      const hosts = (data && data.hosts) || []
      const environment = (data && data.environment) || null
      const warnings = environment ? environmentWarnings(environment) : []

      return h('div', { style: styles.page },
        h('header', { style: styles.header },
          h('div', null,
            h('h2', { style: styles.title }, 'SSH 长连接'),
            h('p', { style: styles.subtitle },
              '维护 ~/.config/ssh-mux/hosts.conf，供 ssh-mux 技能与命令行共用。')),
          h('div', { style: styles.headerActions },
            h(Button, { onClick: load, disabled: loading }, loading ? '刷新中…' : '刷新'),
            h(Button, {
              primary: true,
              disabled: Boolean(editing),
              onClick: () => { setEditing({ mode: 'add' }); setNotice('') },
            }, '新增主机'))),

        h('div', { style: styles.meta },
          h('span', null, `配置文件：${config.path || '—'}`),
          h('span', null, `存在：${config.exists ? '是' : '否'}`),
          h('span', null, `修改时间：${formatTime(config.modifiedAt)}`),
          config.mode ? h('span', null, `权限：${config.mode}`) : null),

        config.error ? h('p', { style: styles.warn }, config.error) : null,
        warnings.length > 0
          ? h('div', { style: styles.warnBox },
            h('strong', null, '环境检查'),
            h('ul', { style: styles.warnList },
              warnings.map((item) => h('li', { key: item.id, style: styles.warnItem },
                h('span', null, item.text),
                item.link
                  ? h('a', {
                    href: item.link,
                    target: '_blank',
                    rel: 'noreferrer',
                    style: styles.link,
                  }, '下载安装')
                  : null,
                item.install !== undefined
                  ? h('span', { style: styles.installRow },
                    h(Button, {
                      disabled: installing,
                      onClick: installParamiko,
                    }, installing ? '安装中…' : '安装 Paramiko'),
                    h('span', { style: styles.hint },
                      item.bootstrap
                        ? '当前 Python 没有 pip，将先执行 ensurepip'
                        : '将执行 python -m pip install paramiko'))
                  : null))))
          : null,
        installError ? h('p', { style: styles.error }, installError) : null,
        installOutput ? h('pre', { style: styles.output }, installOutput) : null,
        error ? h('p', { style: styles.error }, error) : null,
        notice ? h('p', { style: styles.notice }, notice) : null,

        editing ? h(HostForm, {
          mode: editing.mode,
          host: editing.host,
          busy: busy === 'add' || busy === 'edit',
          onSubmit: submit,
          onCancel: () => setEditing(null),
        }) : null,

        loading && !data
          ? h('p', { style: styles.hint }, '正在读取配置…')
          : hosts.length === 0
            ? h('div', { style: styles.empty },
              h('p', null, '还没有配置主机。'),
              h('p', { style: styles.hint }, '点击“新增主机”，或在命令行执行：'),
              h('code', { style: styles.code }, 'ssh-mux.sh host add db --host 10.0.0.5 --user root --password ...'))
            : h('div', { style: styles.tableWrap },
              h('table', { style: styles.table },
                h('thead', null,
                  h('tr', null,
                    ['别名', '地址', '模式', '连接', '代理', '操作'].map((label) =>
                      h('th', { key: label, style: styles.th }, label)))),
                h('tbody', null,
                  hosts.map((host) => h(HostRow, {
                    key: host.alias,
                    host,
                    busy,
                    confirmRemove,
                    perform,
                    onEdit: () => { setEditing({ mode: 'edit', host }); setNotice('') },
                    onRemoveRequest: () => setConfirmRemove(host.alias),
                    onRemoveCancel: () => setConfirmRemove(''),
                  }))))))
    }

    function environmentWarnings(environment) {
      const warnings = []
      if (!environment.python.ok) {
        warnings.push({
          id: 'python',
          text: `Python 版本过低：当前 ${environment.python.version}，需要 ${environment.python.required}+`,
          link: 'https://www.python.org/downloads/',
        })
      }
      if (environment.paramiko.required && !environment.paramiko.ok) {
        warnings.push({
          id: 'paramiko',
          text: '缺少 Paramiko：Windows 原生模式需要它',
          install: true,
          bootstrap: Boolean(environment.pip && environment.pip.ok === false),
        })
      }
      if (environment.platform === 'posix' && !environment.ssh) {
        warnings.push({ id: 'ssh', text: '缺少 ssh 命令；jump 模式需要 OpenSSH 客户端' })
      }
      return warnings
    }

    /** 侧边栏面板入口：主区域显示完整页面。 */
    function SshPage() {
      return h('div', { style: styles.pageScroll }, h(SshPanel))
    }

    function SettingsIcon(props) {
      const size = props && props.size ? props.size : 18
      return h('svg', {
        width: size,
        height: size,
        viewBox: '0 0 24 24',
        fill: 'none',
        'aria-hidden': true,
        style: { display: 'block' },
      },
      h('rect', {
        x: 3,
        y: 4,
        width: 18,
        height: 16,
        rx: 2.5,
        stroke: 'currentColor',
        strokeWidth: 1.6,
      }),
      h('path', {
        d: 'M7 9l3 3-3 3',
        stroke: 'currentColor',
        strokeWidth: 1.6,
        strokeLinecap: 'round',
        strokeLinejoin: 'round',
      }),
      h('path', {
        d: 'M12.5 15h4',
        stroke: 'currentColor',
        strokeWidth: 1.6,
        strokeLinecap: 'round',
      }))
    }

    const styles = {
      pageScroll: {
        flex: 1,
        minHeight: 0,
        overflow: 'auto',
        boxSizing: 'border-box',
        background: 'var(--dsw-alias-bg-base)',
      },
      page: {
        display: 'flex',
        flexDirection: 'column',
        gap: 12,
        padding: '20px 24px 32px',
        color: 'var(--dsw-alias-label-primary)',
        maxWidth: 1080,
        margin: '0 auto',
      },
      header: {
        display: 'flex',
        alignItems: 'flex-start',
        justifyContent: 'space-between',
        gap: 16,
      },
      headerActions: { display: 'flex', gap: 8 },
      title: { margin: 0, fontSize: 18, fontWeight: 600 },
      subtitle: {
        margin: '4px 0 0',
        fontSize: 13,
        color: 'var(--dsw-alias-label-secondary)',
      },
      meta: {
        display: 'flex',
        flexWrap: 'wrap',
        gap: '6px 18px',
        fontSize: 12,
        color: 'var(--dsw-alias-label-secondary)',
        border: '1px solid var(--dsw-alias-border-l1)',
        borderRadius: 8,
        padding: '8px 12px',
        background: 'var(--dsw-alias-bg-layer-1)',
      },
      button: {
        appearance: 'none',
        border: '1px solid var(--dsw-alias-border-l2)',
        background: 'transparent',
        color: 'var(--dsw-alias-label-primary)',
        borderRadius: 6,
        padding: '5px 10px',
        fontSize: 12,
        cursor: 'pointer',
        whiteSpace: 'nowrap',
      },
      buttonPrimary: {
        background: 'var(--dsw-alias-brand-primary)',
        borderColor: 'var(--dsw-alias-brand-primary)',
        color: '#fff',
      },
      buttonDanger: {
        color: 'var(--dsw-alias-state-error-primary)',
        borderColor: 'var(--dsw-alias-state-error-primary)',
      },
      buttonDisabled: { opacity: 0.55, cursor: 'default' },
      tableWrap: {
        border: '1px solid var(--dsw-alias-border-l1)',
        borderRadius: 8,
        overflow: 'hidden',
      },
      table: { width: '100%', borderCollapse: 'collapse', fontSize: 13 },
      th: {
        textAlign: 'left',
        fontWeight: 500,
        fontSize: 12,
        color: 'var(--dsw-alias-label-secondary)',
        padding: '8px 12px',
        background: 'var(--dsw-alias-bg-layer-2)',
        borderBottom: '1px solid var(--dsw-alias-border-l1)',
      },
      tr: { borderBottom: '1px solid var(--dsw-alias-border-l1)' },
      td: { padding: '9px 12px', verticalAlign: 'middle' },
      rowActions: { display: 'flex', gap: 6, flexWrap: 'wrap' },
      card: {
        border: '1px solid var(--dsw-alias-border-l2)',
        borderRadius: 8,
        padding: 16,
        background: 'var(--dsw-alias-bg-layer-1)',
        display: 'flex',
        flexDirection: 'column',
        gap: 12,
      },
      cardHeader: {
        display: 'flex',
        alignItems: 'baseline',
        gap: 10,
        flexWrap: 'wrap',
      },
      grid: {
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
        gap: '10px 16px',
      },
      field: { display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 },
      fieldLabel: { color: 'var(--dsw-alias-label-secondary)' },
      input: {
        width: '100%',
        boxSizing: 'border-box',
        border: '1px solid var(--dsw-alias-border-l2)',
        borderRadius: 6,
        background: 'var(--dsw-alias-bg-base)',
        color: 'var(--dsw-alias-label-primary)',
        padding: '6px 8px',
        fontSize: 13,
      },
      check: {
        display: 'flex',
        alignItems: 'center',
        gap: 6,
        fontSize: 12,
        color: 'var(--dsw-alias-label-secondary)',
        whiteSpace: 'nowrap',
      },
      hint: { fontSize: 12, color: 'var(--dsw-alias-label-secondary)' },
      formActions: { display: 'flex', justifyContent: 'flex-end', gap: 8 },
      error: { margin: 0, fontSize: 12, color: 'var(--dsw-alias-state-error-primary)' },
      notice: { margin: 0, fontSize: 12, color: 'var(--dsw-alias-state-success-primary)' },
      warn: { margin: 0, fontSize: 12, color: 'var(--dsw-alias-state-warn-primary)' },
      warnBox: {
        border: '1px solid var(--dsw-alias-state-warn-primary)',
        borderRadius: 8,
        padding: '8px 12px',
        fontSize: 12,
        color: 'var(--dsw-alias-state-warn-primary)',
        display: 'flex',
        flexDirection: 'column',
        gap: 4,
      },
      warnList: { margin: 0, paddingLeft: 18 },
      warnItem: {
        display: 'flex',
        alignItems: 'center',
        gap: 8,
        flexWrap: 'wrap',
        margin: '2px 0',
      },
      link: { color: 'var(--dsw-alias-brand-primary)', fontSize: 12 },
      installRow: { display: 'inline-flex', alignItems: 'center', gap: 8 },
      output: {
        margin: 0,
        fontSize: 11,
        maxHeight: 200,
        overflow: 'auto',
        background: 'var(--dsw-alias-bg-layer-2)',
        border: '1px solid var(--dsw-alias-border-l1)',
        borderRadius: 6,
        padding: '8px 10px',
        whiteSpace: 'pre-wrap',
        wordBreak: 'break-word',
      },
      empty: {
        border: '1px dashed var(--dsw-alias-border-l2)',
        borderRadius: 8,
        padding: '16px 20px',
        display: 'flex',
        flexDirection: 'column',
        gap: 6,
      },
      code: {
        fontSize: 12,
        fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
        background: 'var(--dsw-alias-bg-layer-2)',
        border: '1px solid var(--dsw-alias-border-l1)',
        borderRadius: 6,
        padding: '6px 8px',
        overflowX: 'auto',
        whiteSpace: 'pre-wrap',
        wordBreak: 'break-all',
      },
    }

    return {
      name: 'dsh-ssh-persistent',
      inject: ['slots'],
      apply(ctx) {
        ctx.slots.inject('settings.plugins.tab', () => ctx.slots.register({
          name: 'settings.plugins.tab',
          id: 'ssh-persistent',
          order: 30,
          label: () => 'SSH 长连接',
        }, SshPanel))

        ctx.slots.inject('settings.section', () => ctx.slots.register({
          name: 'settings.section',
          id: 'ssh-persistent',
          order: 40,
          label: () => 'SSH 长连接',
        }, SshPanel))

        ctx.slots.inject('settings.section.icon', () => ctx.slots.register({
          name: 'settings.section.icon',
          id: 'ssh-persistent',
          order: 40,
        }, SettingsIcon))

        // 侧边栏全局入口：图标进 sidebar.panellist，页面进 main，两者用同一个 id。
        ctx.slots.inject('sidebar.panellist', () => ctx.slots.register({
          name: 'sidebar.panellist',
          id: 'ssh-persistent',
          order: 20,
          label: () => 'SSH 长连接',
        }, SettingsIcon))

        ctx.slots.inject('main', () => ctx.slots.register({
          name: 'main',
          key: 'ssh-persistent',
        }, SshPage))
      },
    }
  },
})
