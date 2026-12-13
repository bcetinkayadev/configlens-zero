import type { Finding, NormalizedConfig } from '../core/schema';

const safeToken = (value: string) => value.replace(/[\r\n\u0000-\u001f]/g, ' ').replace(/["`]/g, '').trim();
const quote = (value: string) => `"${safeToken(value)}"`;
const fortiList = (values: string[]) => values.length ? values.map(quote).join(' ') : '"all"';

function reviewOnly(reason: string, rollback = 'Restore the verified pre-change configuration backup after confirming the affected object and dependencies.') {
  return {
    fix: [`# REVIEW REQUIRED — ${reason}`, '# No universally safe executable change can be inferred from the parsed configuration.'],
    rollback: [`# ROLLBACK — ${rollback}`],
  };
}

function firewallRemediation(config: NormalizedConfig, finding: Finding) {
  const rule = config.firewallRules.find(candidate => candidate.id === finding.ruleRef);
  if (!rule) return null;
  if (config.vendor === 'fortigate') {
    const src = rule.srcAddresses.map(x => x.kind === 'any' ? 'all' : x.value);
    const dst = rule.dstAddresses.map(x => x.kind === 'any' ? 'all' : x.value);
    if (finding.ruleId === 'RULE_LOGGING_DISABLED') {
      return {
        fix: ['# REVIEW REQUIRED — verify log volume and retention first.', 'config firewall policy', `  edit ${safeToken(rule.id)}`, '    set logtraffic all', '  next', 'end'],
        rollback: ['config firewall policy', `  edit ${safeToken(rule.id)}`, '    set logtraffic disable', '  next', 'end'],
      };
    }
    if (finding.ruleId === 'ANY_TO_ANY_ALLOW' || finding.ruleId === 'SENSITIVE_PORT_EXPOSED') {
      return {
        fix: ['# REVIEW REQUIRED — create and validate named address objects before applying.', 'config firewall policy', `  edit ${safeToken(rule.id)}`, '    set srcaddr "APPROVED_SOURCE_OBJECT"', '    set dstaddr "APPROVED_DESTINATION_OBJECT"', '  next', 'end'],
        rollback: ['config firewall policy', `  edit ${safeToken(rule.id)}`, `    set srcaddr ${fortiList(src)}`, `    set dstaddr ${fortiList(dst)}`, '  next', 'end'],
      };
    }
  }
  if (config.vendor === 'mikrotik' && ['ANY_TO_ANY_ALLOW', 'SENSITIVE_PORT_EXPOSED', 'RULE_LOGGING_DISABLED'].includes(finding.ruleId)) {
    const selector = rule.comment ? `[find where comment=${quote(rule.comment)}]` : `numbers=${Math.max(0, rule.order - 1)}`;
    if (finding.ruleId === 'RULE_LOGGING_DISABLED') {
      return {
        fix: ['# REVIEW REQUIRED — verify rule selector with /ip firewall filter print.', `/ip firewall filter set ${selector} log=yes`],
        rollback: [`/ip firewall filter set ${selector} log=no`],
      };
    }
    const source = rule.srcAddresses.length ? rule.srcAddresses.map(x => x.value).join(',') : '0.0.0.0/0';
    return {
      fix: ['# REVIEW REQUIRED — replace with an approved source CIDR and verify selector.', `/ip firewall filter set ${selector} src-address=APPROVED_SOURCE_CIDR`],
      rollback: [`/ip firewall filter set ${selector} src-address=${safeToken(source)}`],
    };
  }
  if (config.vendor === 'linux' && finding.ruleId === 'RULE_LOGGING_DISABLED') {
    return {
      fix: ['# REVIEW REQUIRED — add a matching LOG rule before the ACCEPT/DROP rule, preserving chain order.', '# Example pattern only: iptables -I INPUT <position> <same-match-conditions> -j LOG --log-prefix "firewall "'],
      rollback: ['# Remove only the specifically verified logging rule; do not flush the chain.'],
    };
  }
  return null;
}

function serviceRemediation(config: NormalizedConfig, finding: Finding) {
  const service = config.services.find(candidate => candidate.lineStart === finding.lineStart && candidate.lineEnd === finding.lineEnd)
    ?? config.services.find(candidate => candidate.name.toLowerCase() === (finding.evidence[0] ?? '').toLowerCase());
  const name = service?.name.toLowerCase() ?? '';

  if (config.vendor === 'mikrotik' && ['TELNET_BROAD', 'HTTP_BROAD', 'FTP_BROAD', 'MGMT_BROAD_LISTENER'].includes(finding.ruleId)) {
    const routerName = name === 'http' ? 'www' : name === 'https' ? 'www-ssl' : name;
    if (routerName) return { fix: [`/ip service disable [find where name=${quote(routerName)}]`], rollback: [`/ip service enable [find where name=${quote(routerName)}]`] };
  }
  if (config.vendor === 'mikrotik' && finding.ruleId === 'SNMP_LEGACY') {
    return { fix: ['/snmp set enabled=no'], rollback: ['/snmp set enabled=yes'] };
  }
  if ((config.vendor === 'cisco' || config.vendor === 'ruijie') && finding.ruleId === 'TELNET_BROAD') {
    return { fix: ['configure terminal', 'line vty 0 4', 'transport input ssh', 'end', '# Confirm the actual VTY range and SSH availability before applying.'], rollback: ['# Restore the exact previous transport input statement from the configuration backup.'] };
  }
  if ((config.vendor === 'cisco' || config.vendor === 'ruijie') && finding.ruleId === 'HTTP_BROAD') {
    return { fix: ['configure terminal', 'no ip http server', 'end'], rollback: ['configure terminal', 'ip http server', 'end'] };
  }
  if ((config.vendor === 'cisco' || config.vendor === 'ruijie') && finding.ruleId === 'SSHV1') {
    return { fix: ['configure terminal', 'ip ssh version 2', 'end'], rollback: ['# Restore only if the platform and policy explicitly require SSHv1.'] };
  }
  if (config.vendor === 'linux' && finding.ruleId === 'SSH_ROOT_LOGIN') {
    return { fix: ['# Add or update in /etc/ssh/sshd_config', 'PermitRootLogin no', '# Validate with: sshd -t, then reload the SSH service.'], rollback: ['# Restore the prior PermitRootLogin value from the saved configuration.'] };
  }
  if (config.vendor === 'linux' && finding.ruleId === 'SSH_PASSWORD_AUTH') {
    return { fix: ['# Add or update in /etc/ssh/sshd_config after confirming key access.', 'PasswordAuthentication no', '# Validate with: sshd -t, then reload the SSH service.'], rollback: ['# Restore the prior PasswordAuthentication value from the saved configuration.'] };
  }
  if (config.vendor === 'linux' && finding.ruleId === 'SSHV1') {
    return { fix: ['# Remove any legacy Protocol 1 directive; modern OpenSSH uses SSHv2.', '# Validate with: sshd -t, then reload the SSH service.'], rollback: ['# Reintroduce only if the platform supports it and a formal exception is approved.'] };
  }
  return null;
}

function deviceSpecificRemediation(config: NormalizedConfig, finding: Finding) {
  const iface = config.interfaces.find(candidate => candidate.lineStart === finding.lineStart && candidate.lineEnd === finding.lineEnd);
  const tunnel = config.vpnTunnels.find(candidate => candidate.lineStart === finding.lineStart && candidate.lineEnd === finding.lineEnd);

  if (config.vendor === 'fortigate' && iface && ['WAN_CLEAR_MGMT', 'WAN_SNMP_MGMT'].includes(finding.ruleId)) {
    const current = iface.managementServices.map(x => x.toLowerCase());
    const safe = current.filter(x => !['telnet', 'http', 'snmp'].includes(x));
    const previous = current.length ? current.join(' ') : 'none';
    return {
      fix: ['# REVIEW REQUIRED — confirm the remaining services are required on this interface.', 'config system interface', `  edit ${quote(iface.name)}`, safe.length ? `    set allowaccess ${safe.join(' ')}` : '    unset allowaccess', '  next', 'end'],
      rollback: ['config system interface', `  edit ${quote(iface.name)}`, `    set allowaccess ${previous}`, '  next', 'end'],
    };
  }

  if (config.vendor === 'fortigate' && tunnel && finding.ruleId === 'WEAK_VPN_CRYPTO') {
    return {
      fix: ['# REVIEW REQUIRED — confirm peer interoperability before changing the proposal.', 'config vpn ipsec phase1-interface', `  edit ${quote(tunnel.name)}`, '    set proposal aes256-sha256', '    set dhgrp 14', '  next', 'end'],
      rollback: ['config vpn ipsec phase1-interface', `  edit ${quote(tunnel.name)}`, `    set proposal ${tunnel.encryption.map(safeToken).join(' ') || 'REVIEW_PREVIOUS_PROPOSAL'}`, tunnel.dhGroup ? `    set dhgrp ${safeToken(tunnel.dhGroup)}` : '    # Restore previous DH group from the backup.', '  next', 'end'],
    };
  }

  if (config.vendor === 'linux' && finding.ruleId === 'WEAK_SERVICE_CRYPTO') {
    const cipherLine = config.parseWarnings.find(x => x.line === finding.lineStart);
    return { fix: ['# Edit /etc/ssh/sshd_config and remove legacy ciphers, MACs and key exchanges.', '# Keep only algorithms supported by the installed OpenSSH version and current policy.', '# Validate with: sshd -t, then reload the SSH service.'], rollback: [`# Restore the previous cipher configuration from the approved backup.${cipherLine ? ` Parser note: ${safeToken(cipherLine.code)}` : ''}`] };
  }
  return null;
}

export function attachRemediation(config: NormalizedConfig, findings: Finding[]): Finding[] {
  return findings.map(finding => {
    const remediation = firewallRemediation(config, finding)
      ?? serviceRemediation(config, finding)
      ?? deviceSpecificRemediation(config, finding);
    if (remediation) return { ...finding, fix: remediation.fix, rollback: remediation.rollback };
    const fallback = reviewOnly(
      `${finding.ruleId} requires a platform-specific change that cannot be inferred safely from this export. Follow the recommendation and verify the exact command syntax on the device release.`,
      'Re-apply the saved, verified pre-change configuration and confirm service recovery.',
    );
    return { ...finding, fix: fallback.fix, rollback: fallback.rollback };
  });
}
