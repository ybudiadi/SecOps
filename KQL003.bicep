@description('Log Analytics workspace that has Microsoft Sentinel enabled and holds the MDE tables, the MWG Syslog data, and the Kql002MwgTransactions function.')
param workspaceName string

@description('Create the rules enabled.')
param enableRules bool = true

@description('Open an incident for every chain alert. Leave false so that only the correlation rule opens incidents. Set true if the workspace is onboarded to the Defender portal, where Microsoft advises keeping incident creation enabled.')
param chainAlertsCreateIncidents bool = false

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

// The displayName values must match the ChainRules table in KQL003-Correlation.kql: the correlation rule finds chain alerts by AlertName.
var chainRules = [
  {
    key: 'chain1'
    displayName: 'MDE and MWG: chain 1 (R2c) PowerShell cradle fetching a .ps1'
    description: 'Chain 1 (R2c) building-block alert. An authenticated MWG PowerShell request was allowed to a .ps1 and matches an MDE network event whose initiating PowerShell command line has the web request, both proxy switches, and a pipe to iex. Three or more distinct chain alerts on one host raise the correlation alert. See KQL003.md.'
    query: loadTextContent('KQL003-Chain1.kql')
    tactics: [ 'Execution', 'CommandAndControl' ]
    techniques: [ 'T1059', 'T1105' ]
    customDetails: {
      Chain: 'Chain'
      DeviceId: 'DeviceId'
      MdeReportId: 'MdeReportId'
      Gateway: 'Gateway'
      ProxyIP: 'ProxyIP'
      AssetExtension: 'AssetExtension'
      UrlCategory: 'UrlCategory'
      HttpStatus: 'HttpStatus'
      FileTime: 'FileTime'
      ArtifactPath: 'ArtifactPath'
      AmsiTime: 'AmsiTime'
    }
  }
  {
    key: 'chain2'
    displayName: 'MDE and MWG: chain 2 (R3) PowerShell cradle fetching a disguised asset'
    description: 'Chain 2 (R3) building-block alert. The chain 1 cradle fetched a disguised asset (.txt, .png, .js, or a similar web file) instead of a .ps1. Three or more distinct chain alerts on one host raise the correlation alert. See KQL003.md.'
    query: loadTextContent('KQL003-Chain2.kql')
    tactics: [ 'Execution', 'CommandAndControl', 'DefenseEvasion' ]
    techniques: [ 'T1059', 'T1105', 'T1036' ]
    customDetails: {
      Chain: 'Chain'
      DeviceId: 'DeviceId'
      MdeReportId: 'MdeReportId'
      Gateway: 'Gateway'
      ProxyIP: 'ProxyIP'
      AssetExtension: 'AssetExtension'
      UrlCategory: 'UrlCategory'
      HttpStatus: 'HttpStatus'
      FileTime: 'FileTime'
      ArtifactPath: 'ArtifactPath'
      AmsiTime: 'AmsiTime'
    }
  }
  {
    key: 'chain3'
    displayName: 'MDE and MWG: chain 3 proxy challenge and blocks, then first-seen destination'
    description: 'Chain 3 building-block alert. A client got an MWG authentication challenge and a client allow-list block, then made an authenticated PowerShell web request through a different proxy to a destination first seen for that client in the last two days. Three or more distinct chain alerts on one host raise the correlation alert. See KQL003.md.'
    query: loadTextContent('KQL003-Chain3.kql')
    tactics: [ 'CommandAndControl' ]
    techniques: [ 'T1071' ]
    customDetails: {
      Chain: 'Chain'
      DeviceId: 'DeviceId'
      MdeReportId: 'MdeReportId'
      Gateway: 'Gateway'
      ProxyIP: 'ProxyIP'
      UrlCategory: 'UrlCategory'
      HttpStatus: 'HttpStatus'
      AuthTime: 'AuthTime'
      BlockTimes: 'BlockTimes'
      BlockGateways: 'BlockGateways'
      BlockRules: 'BlockRules'
    }
  }
  {
    key: 'chain4'
    displayName: 'MDE and MWG: chain 4 (D1A) TEMP JavaScript, wscript and dllhost callback'
    description: 'Chain 4 (D1A) building-block alert. PowerShell fetched a .js file into TEMP, wscript.exe ran it, and its dllhost.exe child called back to the same destination through MWG. Three or more distinct chain alerts on one host raise the correlation alert. See KQL003.md.'
    query: loadTextContent('KQL003-Chain4.kql')
    tactics: [ 'Execution', 'CommandAndControl' ]
    techniques: [ 'T1059', 'T1071' ]
    customDetails: {
      Chain: 'Chain'
      DeviceId: 'DeviceId'
      MdeReportId: 'MdeReportId'
      Gateway: 'Gateway'
      ProxyIP: 'ProxyIP'
      HttpStatus: 'HttpStatus'
      FileTime: 'FileTime'
      ArtifactPath: 'ArtifactPath'
      ScriptTime: 'ScriptTime'
      CallbackCount: 'CallbackCount'
    }
  }
]

resource chainAlertRules 'Microsoft.SecurityInsights/alertRules@2025-09-01' = [for rule in chainRules: {
  name: guid(workspace.id, 'KQL003', rule.key)
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: rule.displayName
    description: rule.description
    severity: 'Informational'
    enabled: enableRules
    query: rule.query
    queryFrequency: 'PT30M'
    queryPeriod: 'P2D'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionEnabled: false
    suppressionDuration: 'PT1H'
    tactics: rule.tactics
    techniques: rule.techniques
    eventGroupingSettings: {
      aggregationKind: 'AlertPerResult'
    }
    incidentConfiguration: {
      createIncident: chainAlertsCreateIncidents
      groupingConfiguration: {
        enabled: false
        reopenClosedIncident: false
        lookbackDuration: 'PT5H'
        matchingMethod: 'AllEntities'
        groupByEntities: []
        groupByAlertDetails: []
        groupByCustomDetails: []
      }
    }
    entityMappings: [
      {
        entityType: 'Host'
        fieldMappings: [
          {
            identifier: 'FullName'
            columnName: 'DeviceName'
          }
        ]
      }
      {
        entityType: 'IP'
        fieldMappings: [
          {
            identifier: 'Address'
            columnName: 'ClientIP'
          }
        ]
      }
      {
        entityType: 'DNS'
        fieldMappings: [
          {
            identifier: 'DomainName'
            columnName: 'DestinationDomain'
          }
        ]
      }
    ]
    customDetails: rule.customDetails
  }
}]

resource correlationRule 'Microsoft.SecurityInsights/alertRules@2025-09-01' = {
  name: guid(workspace.id, 'KQL003', 'correlation')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'MDE and MWG: correlated chain activity (3 or more distinct chain rules on one host)'
    description: 'Aggregated alert. Three or more distinct MDE and MWG chain rules (chains 1 to 4) alerted on the same host within 24 hours. Medium at three distinct rules, High at four or more. The alert fires once when the count first reaches each level. See KQL003.md.'
    severity: 'Medium'
    enabled: enableRules
    query: loadTextContent('KQL003-Correlation.kql')
    queryFrequency: 'PT30M'
    queryPeriod: 'P2D'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionEnabled: false
    suppressionDuration: 'PT1H'
    tactics: [ 'Execution', 'CommandAndControl', 'DefenseEvasion' ]
    techniques: [ 'T1059', 'T1105', 'T1036', 'T1071' ]
    eventGroupingSettings: {
      aggregationKind: 'AlertPerResult'
    }
    incidentConfiguration: {
      createIncident: true
      groupingConfiguration: {
        enabled: true
        reopenClosedIncident: false
        lookbackDuration: 'PT24H'
        matchingMethod: 'Selected'
        groupByEntities: [ 'Host' ]
        groupByAlertDetails: []
        groupByCustomDetails: []
      }
    }
    entityMappings: [
      {
        entityType: 'Host'
        fieldMappings: [
          {
            identifier: 'FullName'
            columnName: 'Host'
          }
        ]
      }
    ]
    customDetails: {
      DistinctRules: 'DistinctRules'
      Chains: 'Chains'
      RuleNames: 'RuleNames'
      FirstAlert: 'FirstAlert'
      LastAlert: 'LastAlert'
      TriggerAlertId: 'TriggerAlertId'
      AlertIds: 'AlertIds'
    }
    alertDetailsOverride: {
      alertDisplayNameFormat: 'MDE and MWG: correlated chain activity on {{Host}} ({{DistinctRules}} distinct rules)'
      alertDescriptionFormat: '{{DistinctRules}} distinct chain rules alerted on {{Host}} within {{WindowHours}} hours: {{RuleNames}}.'
      alertSeverityColumnName: 'AlertSeverity'
    }
  }
}

output chainRuleIds array = [for (rule, i) in chainRules: chainAlertRules[i].id]
output correlationRuleId string = correlationRule.id
