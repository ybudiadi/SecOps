@description('Sentinel-enabled workspace receiving MDE DeviceProcessEvents, DeviceNetworkEvents and DeviceFileEvents.')
param workspaceName string

@minLength(2)
@description('Distinct proxy IP addresses as seen in MDE RemoteIP, without CIDR prefixes.')
param proxyIPs array

@description('Proxy DNS names without schemes, ports or trailing dots.')
param proxyHostNames array = []

@description('Enable the rules. Deploy disabled first to validate the queries in Logs.')
param enableRules bool = false

@description('Create incidents for the Informational source alerts. Enable if required by your Defender portal incident workflow.')
param chainAlertsCreateIncidents bool = false

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

var common = 'let ProxyIPs = dynamic(${string(proxyIPs)});\nlet ProxyHostNames = dynamic(${string(proxyHostNames)});\n${loadTextContent('KQL004-Common.kql')}\n'
var downloads = loadTextContent('KQL004-Downloads.kql')
var cradle = loadTextContent('KQL004-Cradle.kql')
var proxyConnections = loadTextContent('KQL004-ProxyConnections.kql')
var cradlePrelude = '${common}let DownloadStart = EvidenceStart;\n${downloads}\n'
var chainRules = [
  {
    name: 'MDE only: chain 1 (R2c) PowerShell script cradle'
    description: 'PowerShell process with a proxy-marked web-request pipeline to Invoke-Expression and a .ps1 request URI.'
    query: '${cradlePrelude}let DetectPs1 = true;\n${cradle}'
  }
  {
    name: 'MDE only: chain 2 (R3) disguised asset cradle'
    description: 'PowerShell process with a proxy-marked web-request pipeline to Invoke-Expression and a masquerading asset extension.'
    query: '${cradlePrelude}let DetectPs1 = false;\n${cradle}'
  }
  {
    name: 'MDE only: chain 3 proxy switch to first-observed domain'
    description: 'Two or more PowerShell TCP connection failures before success through a different configured proxy to a first-observed domain. This is a TCP heuristic, not HTTP authentication or policy evidence.'
    query: '${common}let ProxyHistoryStart = HistoryStart;\n${proxyConnections}\n${loadTextContent('KQL004-Chain3.kql')}'
  }
  {
    name: 'MDE only: chain 4 (D1A) TEMP JavaScript and dllhost egress'
    description: 'PowerShell proxy evidence and a TEMP JavaScript write, followed by direct WScript and dllhost descendants and public or configured-proxy egress.'
    query: '${common}let DownloadStart = EvidenceStart - 17m;\nlet ProxyHistoryStart = EvidenceStart - 14m;\n${downloads}\n${proxyConnections}\n${loadTextContent('KQL004-Chain4.kql')}'
  }
]

var sourceNames = string(map(chainRules, rule => rule.name))
var correlation = 'let SourceRules = print Names = dynamic(${sourceNames}) | mv-expand AlertName = Names to typeof(string) | project AlertName;\n${loadTextContent('KQL004-Correlation.kql')}'
var correlationSeverities = ['Medium', 'High']
var schedule = {
  enabled: enableRules
  queryFrequency: 'PT30M'
  queryPeriod: 'P2D'
  triggerOperator: 'GreaterThan'
  triggerThreshold: 0
  suppressionEnabled: false
  suppressionDuration: 'PT1H'
  eventGroupingSettings: {
    aggregationKind: 'AlertPerResult'
  }
}
var hostMapping = [
  {
    entityType: 'Host'
    fieldMappings: [
      {
        identifier: 'FullName'
        columnName: 'DeviceName'
      }
    ]
  }
]

resource chainRulesDeployment 'Microsoft.SecurityInsights/alertRules@2025-09-01' = [for (rule, i) in chainRules: {
  name: guid(workspace.id, 'KQL004', 'chain', string(i + 1))
  scope: workspace
  kind: 'Scheduled'
  properties: union(schedule, {
    displayName: rule.name
    description: rule.description
    severity: 'Informational'
    query: '${join(map(split(rule.query, '\n'), line => trim(line)), '\n')}\n| where isnotempty(DeviceId)'
    incidentConfiguration: {
      createIncident: chainAlertsCreateIncidents
    }
    entityMappings: hostMapping
    customDetails: {
      DeviceId: 'DeviceId'
      DeviceName: 'DeviceName'
      MdeReportId: 'ReportId'
      DestinationDomain: 'DestinationDomain'
    }
  })
}]

resource correlationRulesDeployment 'Microsoft.SecurityInsights/alertRules@2025-09-01' = [for severity in correlationSeverities: {
  name: guid(workspace.id, 'KQL004', 'correlation', severity)
  scope: workspace
  kind: 'Scheduled'
  properties: union(schedule, {
    displayName: 'MDE only: correlated chain activity (${severity})'
    description: 'At least three distinct KQL004 source rules alerted on the same MDE device within 24 hours.'
    severity: severity
    query: '${correlation}\n| where AlertSeverity == "${severity}"'
    incidentConfiguration: {
      createIncident: true
    }
    entityMappings: hostMapping
    customDetails: {
      DeviceId: 'DeviceId'
      DistinctRules: 'DistinctRules'
      RuleNames: 'RuleNames'
      FirstAlert: 'FirstAlert'
      AlertIds: 'AlertIds'
    }
  })
}]
