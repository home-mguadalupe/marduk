// Reads one AWS account into a snapshot: a flat list of resources with only the fields the app
// uses. Every call here is a Describe / List / Get / Search, except iam:GenerateCredentialReport, which
// makes AWS prepare a report and changes nothing in the account. Secrets are never asked for:
// no user data, environment variables or tags other than Name.
//
// A call that fails (often a role without that permission) does not fail the snapshot. It is
// recorded in `errors` with the resource types it leaves out, so nothing passes for "none found".
const ec2 = require('@aws-sdk/client-ec2');
const elb = require('@aws-sdk/client-elastic-load-balancing-v2');
const rds = require('@aws-sdk/client-rds');
const s3 = require('@aws-sdk/client-s3');
const s3control = require('@aws-sdk/client-s3-control');
const iam = require('@aws-sdk/client-iam');
const trail = require('@aws-sdk/client-cloudtrail');
const guard = require('@aws-sdk/client-guardduty');

const VERSION = 2; // goes up when more is read: older snapshots are then taken again
const REGIONS_AT_ONCE = 4;
const HOME = 'us-east-1'; // answers for what is not in a region

// Runs fn over items, at most n at a time.
async function pool(items, n, fn) {
  const queue = [...items];
  await Promise.all(Array.from({ length: Math.min(n, queue.length) }, async () => {
    while (queue.length) await fn(queue.shift());
  }));
}

async function pages(client, Command, input, field, tokenIn = 'NextToken', tokenOut = tokenIn) {
  const out = [];
  let token;
  do {
    const r = await client.send(new Command({ ...input, ...(token && { [tokenIn]: token }) }));
    out.push(...(r[field] || []));
    token = r[tokenOut];
  } while (token);
  return out;
}

const nameTag = (x, id) => (x.Tags || x.TagSet || []).find((t) => t.Key === 'Name')?.Value || id;
const PROTO = { 6: 'tcp', 17: 'udp', 1: 'icmp', 58: 'icmpv6', '-1': 'all' };
const proto = (p) => PROTO[p] || String(p);

// One rule for each source or destination: { proto, from, to, peer, note }.
function sgRules(permissions = []) {
  return permissions.flatMap((p) => {
    const base = { proto: proto(p.IpProtocol), from: p.FromPort ?? null, to: p.ToPort ?? null };
    return [
      ...(p.IpRanges || []).map((r) => ({ ...base, peer: r.CidrIp, note: r.Description || '' })),
      ...(p.Ipv6Ranges || []).map((r) => ({ ...base, peer: r.CidrIpv6, note: r.Description || '' })),
      ...(p.UserIdGroupPairs || []).map((r) => ({ ...base, peer: r.GroupId, note: r.Description || '' })),
      ...(p.PrefixListIds || []).map((r) => ({ ...base, peer: r.PrefixListId, note: r.Description || '' })),
    ];
  });
}

const routeTarget = (r) => r.GatewayId || r.TransitGatewayId || r.VpcPeeringConnectionId || r.NatGatewayId || r.NetworkInterfaceId
  || r.EgressOnlyInternetGatewayId || r.LocalGatewayId || r.CarrierGatewayId || r.CoreNetworkArn || r.InstanceId || 'unknown';

// The calls of a region: [types it fills, service, function -> resources].
const REGIONAL = [
  [['vpc'], 'ec2', async (c) => (await pages(c, ec2.DescribeVpcsCommand, {}, 'Vpcs')).map((v) => ({
    type: 'vpc', id: v.VpcId, name: nameTag(v, v.VpcId), isDefault: !!v.IsDefault,
    cidrs: [...(v.CidrBlockAssociationSet || []).map((x) => x.CidrBlock), ...(v.Ipv6CidrBlockAssociationSet || []).map((x) => x.Ipv6CidrBlock)].filter(Boolean) }))],
  [['flowlog'], 'ec2', async (c) => (await pages(c, ec2.DescribeFlowLogsCommand, {}, 'FlowLogs')).map((f) => ({
    type: 'flowlog', id: f.FlowLogId, name: nameTag(f, f.FlowLogId), resource: f.ResourceId, status: f.FlowLogStatus, traffic: f.TrafficType }))],
  [['subnet'], 'ec2', async (c) => (await pages(c, ec2.DescribeSubnetsCommand, {}, 'Subnets')).map((s) => ({
    type: 'subnet', id: s.SubnetId, name: nameTag(s, s.SubnetId), vpc: s.VpcId, az: s.AvailabilityZone, publicIpOnLaunch: !!s.MapPublicIpOnLaunch,
    cidrs: [s.CidrBlock, ...(s.Ipv6CidrBlockAssociationSet || []).map((x) => x.Ipv6CidrBlock)].filter(Boolean) }))],
  [['routetable'], 'ec2', async (c) => (await pages(c, ec2.DescribeRouteTablesCommand, {}, 'RouteTables')).map((t) => ({
    type: 'routetable', id: t.RouteTableId, name: nameTag(t, t.RouteTableId), vpc: t.VpcId,
    main: (t.Associations || []).some((a) => a.Main), subnets: (t.Associations || []).map((a) => a.SubnetId).filter(Boolean),
    routes: (t.Routes || []).map((r) => ({ dest: r.DestinationCidrBlock || r.DestinationIpv6CidrBlock || r.DestinationPrefixListId, target: routeTarget(r), state: r.State })) }))],
  [['securitygroup'], 'ec2', async (c) => (await pages(c, ec2.DescribeSecurityGroupsCommand, {}, 'SecurityGroups')).map((g) => ({
    type: 'securitygroup', id: g.GroupId, name: g.GroupName, vpc: g.VpcId, description: g.Description || '', in: sgRules(g.IpPermissions), out: sgRules(g.IpPermissionsEgress) }))],
  [['nacl'], 'ec2', async (c) => (await pages(c, ec2.DescribeNetworkAclsCommand, {}, 'NetworkAcls')).map((n) => ({
    type: 'nacl', id: n.NetworkAclId, name: nameTag(n, n.NetworkAclId), vpc: n.VpcId, isDefault: !!n.IsDefault, subnets: (n.Associations || []).map((a) => a.SubnetId),
    entries: (n.Entries || []).map((e) => ({ num: e.RuleNumber, egress: !!e.Egress, proto: proto(e.Protocol), cidr: e.CidrBlock || e.Ipv6CidrBlock, action: e.RuleAction,
      from: e.PortRange?.From ?? e.IcmpTypeCode?.Type ?? null, to: e.PortRange?.To ?? e.IcmpTypeCode?.Type ?? null })).sort((a, b) => a.num - b.num) }))],
  [['eni'], 'ec2', async (c) => (await pages(c, ec2.DescribeNetworkInterfacesCommand, {}, 'NetworkInterfaces')).map((e) => ({
    type: 'eni', id: e.NetworkInterfaceId, name: nameTag(e, e.Description || e.NetworkInterfaceId), vpc: e.VpcId, subnet: e.SubnetId, kind: e.InterfaceType || '',
    attachedTo: e.Attachment?.InstanceId || '', sgs: (e.Groups || []).map((g) => g.GroupId),
    ips: [...(e.PrivateIpAddresses || []).map((p) => p.PrivateIpAddress), ...(e.Ipv6Addresses || []).map((p) => p.Ipv6Address)],
    publicIps: [...new Set((e.PrivateIpAddresses || []).map((p) => p.Association?.PublicIp).filter(Boolean))],
    pairs: Object.fromEntries((e.PrivateIpAddresses || []).filter((p) => p.Association?.PublicIp).map((p) => [p.PrivateIpAddress, p.Association.PublicIp])) }))],
  [['instance'], 'ec2', async (c) => (await pages(c, ec2.DescribeInstancesCommand, {}, 'Reservations')).flatMap((r) => r.Instances || []).filter((i) => i.State?.Name !== 'terminated').map((i) => ({
    type: 'instance', id: i.InstanceId, name: nameTag(i, i.InstanceId), vpc: i.VpcId, subnet: i.SubnetId, state: i.State?.Name, size: i.InstanceType, platform: i.PlatformDetails || '',
    ips: (i.NetworkInterfaces || []).flatMap((n) => (n.PrivateIpAddresses || []).map((p) => p.PrivateIpAddress)), publicIps: i.PublicIpAddress ? [i.PublicIpAddress] : [],
    sgs: (i.SecurityGroups || []).map((g) => g.GroupId), imdsV2: i.MetadataOptions?.HttpEndpoint === 'disabled' || i.MetadataOptions?.HttpTokens === 'required',
    profile: i.IamInstanceProfile?.Arn?.split('/').pop() || '' }))],
  [['eip'], 'ec2', async (c) => ((await c.send(new ec2.DescribeAddressesCommand({}))).Addresses || []).map((a) => ({
    type: 'eip', id: a.AllocationId || a.PublicIp, name: nameTag(a, a.PublicIp), publicIps: [a.PublicIp], attachedTo: a.InstanceId || a.NetworkInterfaceId || '', used: !!a.AssociationId }))],
  [['igw'], 'ec2', async (c) => (await pages(c, ec2.DescribeInternetGatewaysCommand, {}, 'InternetGateways')).map((g) => ({
    type: 'igw', id: g.InternetGatewayId, name: nameTag(g, g.InternetGatewayId), vpc: g.Attachments?.[0]?.VpcId || '' }))],
  [['nat'], 'ec2', async (c) => (await pages(c, ec2.DescribeNatGatewaysCommand, {}, 'NatGateways')).filter((n) => n.State !== 'deleted').map((n) => ({
    type: 'nat', id: n.NatGatewayId, name: nameTag(n, n.NatGatewayId), vpc: n.VpcId, subnet: n.SubnetId, state: n.State, kind: n.ConnectivityType,
    ips: (n.NatGatewayAddresses || []).map((a) => a.PrivateIp).filter(Boolean), publicIps: (n.NatGatewayAddresses || []).map((a) => a.PublicIp).filter(Boolean) }))],
  [['peering'], 'ec2', async (c) => (await pages(c, ec2.DescribeVpcPeeringConnectionsCommand, {}, 'VpcPeeringConnections')).filter((p) => p.Status?.Code !== 'deleted').map((p) => ({
    type: 'peering', id: p.VpcPeeringConnectionId, name: nameTag(p, p.VpcPeeringConnectionId), state: p.Status?.Code,
    from: `${p.RequesterVpcInfo?.OwnerId}/${p.RequesterVpcInfo?.VpcId}`, to: `${p.AccepterVpcInfo?.OwnerId}/${p.AccepterVpcInfo?.VpcId}` }))],
  [['tgw'], 'ec2', async (c) => (await pages(c, ec2.DescribeTransitGatewaysCommand, {}, 'TransitGateways')).filter((t) => t.State !== 'deleted').map((t) => ({
    type: 'tgw', id: t.TransitGatewayId, name: nameTag(t, t.TransitGatewayId), owner: t.OwnerId || '', state: t.State, description: t.Description || '',
    sgReferences: t.Options?.SecurityGroupReferencingSupport === 'enable' }))],
  // Of every kind: VPC, VPN, Direct Connect, peering… The second call adds the subnets of those of a VPC.
  [['tgwattachment'], 'ec2', async (c) => {
    const subnets = new Map((await pages(c, ec2.DescribeTransitGatewayVpcAttachmentsCommand, {}, 'TransitGatewayVpcAttachments')).map((t) => [t.TransitGatewayAttachmentId, t.SubnetIds || []]));
    return (await pages(c, ec2.DescribeTransitGatewayAttachmentsCommand, {}, 'TransitGatewayAttachments')).filter((t) => t.State !== 'deleted').map((t) => ({
      type: 'tgwattachment', id: t.TransitGatewayAttachmentId, name: nameTag(t, t.TransitGatewayAttachmentId), kind: t.ResourceType, gateway: t.TransitGatewayId, state: t.State,
      vpc: t.ResourceType === 'vpc' ? t.ResourceId : '', far: t.ResourceType === 'vpc' ? '' : t.ResourceId || '', owner: t.ResourceOwnerId || '', subnets: subnets.get(t.TransitGatewayAttachmentId) || [] }));
  }],
  // Only the account that owns the transit gateway can read them. One that fails fails them all:
  // without its routes or associations a table would look as if it dropped the traffic.
  [['tgwroutetable'], 'ec2', async (c) => {
    const out = [];
    for (const t of await pages(c, ec2.DescribeTransitGatewayRouteTablesCommand, {}, 'TransitGatewayRouteTables')) {
      if (t.State === 'deleted') continue;
      const TransitGatewayRouteTableId = t.TransitGatewayRouteTableId;
      const associated = await pages(c, ec2.GetTransitGatewayRouteTableAssociationsCommand, { TransitGatewayRouteTableId }, 'Associations');
      const routes = [];
      let NextToken;
      let more;
      do {
        const r = await c.send(new ec2.SearchTransitGatewayRoutesCommand({ TransitGatewayRouteTableId, Filters: [{ Name: 'state', Values: ['active', 'blackhole'] }], MaxResults: 1000, ...(NextToken && { NextToken }) }));
        routes.push(...(r.Routes || []));
        NextToken = r.NextToken;
        more = !!r.AdditionalRoutesAvailable;
      } while (NextToken);
      out.push({ type: 'tgwroutetable', id: TransitGatewayRouteTableId, name: nameTag(t, TransitGatewayRouteTableId), gateway: t.TransitGatewayId, partial: more,
        attachments: associated.filter((a) => a.State === 'associated').map((a) => a.TransitGatewayAttachmentId),
        routes: routes.map((r) => ({ dest: r.DestinationCidrBlock || r.PrefixListId, state: r.State, how: r.Type,
          target: (r.TransitGatewayAttachments || []).map((a) => a.TransitGatewayAttachmentId).join(', '), via: (r.TransitGatewayAttachments || []).map((a) => ({ id: a.TransitGatewayAttachmentId, kind: a.ResourceType, far: a.ResourceId || '' })) })) });
    }
    return out;
  }],
  [['vgw'], 'ec2', async (c) => ((await c.send(new ec2.DescribeVpnGatewaysCommand({}))).VpnGateways || []).filter((g) => g.State !== 'deleted').map((g) => ({
    type: 'vgw', id: g.VpnGatewayId, name: nameTag(g, g.VpnGatewayId), state: g.State, vpc: (g.VpcAttachments || []).find((a) => a.State === 'attached')?.VpcId || '' }))],
  [['endpoint'], 'ec2', async (c) => (await pages(c, ec2.DescribeVpcEndpointsCommand, {}, 'VpcEndpoints')).map((e) => ({
    type: 'endpoint', id: e.VpcEndpointId, name: nameTag(e, e.VpcEndpointId), vpc: e.VpcId, service: e.ServiceName, kind: e.VpcEndpointType, state: e.State }))],
  // With their entries, which rules and routes refer to. One that can't be read fails them all:
  // a list without its entries would look empty.
  [['prefixlist'], 'ec2', async (c) => {
    const out = [];
    for (const l of await pages(c, ec2.DescribeManagedPrefixListsCommand, {}, 'PrefixLists')) {
      const entries = await pages(c, ec2.GetManagedPrefixListEntriesCommand, { PrefixListId: l.PrefixListId }, 'Entries');
      out.push({ type: 'prefixlist', id: l.PrefixListId, name: l.PrefixListName, owner: l.OwnerId, cidrs: entries.map((e) => e.Cidr) });
    }
    return out;
  }],
  [['volume'], 'ec2', async (c) => (await pages(c, ec2.DescribeVolumesCommand, {}, 'Volumes')).map((v) => ({
    type: 'volume', id: v.VolumeId, name: nameTag(v, v.VolumeId), sizeGb: v.Size, encrypted: !!v.Encrypted, attachedTo: v.Attachments?.[0]?.InstanceId || '' }))],
  [['ebsdefault'], 'ec2', async (c, region) => [{ type: 'ebsdefault', id: region, name: 'EBS encryption by default', encrypted: !!(await c.send(new ec2.GetEbsEncryptionByDefaultCommand({}))).EbsEncryptionByDefault }]],
  [['loadbalancer'], 'elb', async (c) => {
    const out = [];
    for (const l of await pages(c, elb.DescribeLoadBalancersCommand, {}, 'LoadBalancers', 'Marker', 'NextMarker')) {
      const listeners = await pages(c, elb.DescribeListenersCommand, { LoadBalancerArn: l.LoadBalancerArn }, 'Listeners', 'Marker', 'NextMarker');
      out.push({ type: 'loadbalancer', id: l.LoadBalancerArn.split(':loadbalancer/').pop(), name: l.LoadBalancerName, vpc: l.VpcId, kind: l.Type, public: l.Scheme === 'internet-facing', dns: l.DNSName, sgs: l.SecurityGroups || [],
        listeners: listeners.map((x) => ({ proto: x.Protocol, port: x.Port, policy: x.SslPolicy || '', redirect: (x.DefaultActions || []).some((a) => a.RedirectConfig?.Protocol === 'HTTPS') })) });
    }
    return out;
  }],
  [['database'], 'rds', async (c) => (await pages(c, rds.DescribeDBInstancesCommand, {}, 'DBInstances', 'Marker')).map((d) => ({
    type: 'database', id: d.DBInstanceIdentifier, name: d.DBInstanceIdentifier, vpc: d.DBSubnetGroup?.VpcId || '', engine: `${d.Engine} ${d.EngineVersion}`, dns: d.Endpoint?.Address || '', port: d.Endpoint?.Port || null,
    public: !!d.PubliclyAccessible, encrypted: !!d.StorageEncrypted, backupDays: d.BackupRetentionPeriod || 0, sgs: (d.VpcSecurityGroups || []).map((g) => g.VpcSecurityGroupId) }))],
  [['detector'], 'guardduty', async (c) => {
    const out = [];
    for (const id of await pages(c, guard.ListDetectorsCommand, {}, 'DetectorIds')) {
      out.push({ type: 'detector', id, name: 'GuardDuty', enabled: (await c.send(new guard.GetDetectorCommand({ DetectorId: id }))).Status === 'ENABLED' });
    }
    return out;
  }],
];

// Answers null when AWS says that there is none, and fails for anything else.
const orNone = (p, ...names) => p.catch((err) => {
  if (names.includes(err.name)) return null;
  throw err;
});

const allBlocked = (c) => !!(c && c.BlockPublicAcls && c.IgnorePublicAcls && c.BlockPublicPolicy && c.RestrictPublicBuckets);

const GLOBAL = [
  [['iamuser'], async (c) => {
    // AWS makes the report in a few seconds, and keeps it for four hours.
    for (let i = 0; i < 20; i += 1) {
      if ((await c.iam.send(new iam.GenerateCredentialReportCommand({}))).State === 'COMPLETE') break;
      await new Promise((r) => { setTimeout(r, 1500); });
    }
    const report = await c.iam.send(new iam.GetCredentialReportCommand({}));
    return parseCredentialReport(Buffer.from(report.Content).toString('utf8'));
  }],
  [['passwordpolicy'], async (c) => {
    const r = await orNone(c.iam.send(new iam.GetAccountPasswordPolicyCommand({})), 'NoSuchEntityException', 'NoSuchEntity');
    const p = r?.PasswordPolicy;
    return [{ type: 'passwordpolicy', id: 'account', name: 'IAM password policy', set: !!p, minLength: p?.MinimumPasswordLength || 0, reuse: p?.PasswordReusePrevention || 0 }];
  }],
  [['accountblock'], async (c, account) => {
    const r = await orNone(c.s3control.send(new s3control.GetPublicAccessBlockCommand({ AccountId: account })), 'NoSuchPublicAccessBlockConfiguration');
    return [{ type: 'accountblock', id: 'account', name: 'S3 Block Public Access (account)', blocked: allBlocked(r?.PublicAccessBlockConfiguration) }];
  }],
  [['bucket'], async (c) => {
    // AWS gives the region of each bucket only when asked for pages.
    const Buckets = await pages(c.s3, s3.ListBucketsCommand, { MaxBuckets: 1000 }, 'Buckets', 'ContinuationToken');
    const out = [];
    await pool(Buckets, 6, async (b) => {
      const Bucket = b.Name;
      const row = { type: 'bucket', id: Bucket, name: Bucket, region: b.BucketRegion || '', blocked: null, publicPolicy: null };
      // One bucket can refuse with its own policy: it is then unknown, not "not public".
      try {
        row.blocked = allBlocked((await orNone(c.s3.send(new s3.GetPublicAccessBlockCommand({ Bucket })), 'NoSuchPublicAccessBlockConfiguration'))?.PublicAccessBlockConfiguration);
      } catch {}
      try {
        row.publicPolicy = !!(await orNone(c.s3.send(new s3.GetBucketPolicyStatusCommand({ Bucket })), 'NoSuchBucketPolicy'))?.PolicyStatus?.IsPublic;
      } catch {}
      out.push(row);
    });
    return out;
  }],
  // Trails of all regions show up in each one, also those of the organization.
  [['trail'], async (c) => {
    const { trailList = [] } = await c.trail.send(new trail.DescribeTrailsCommand({}));
    const out = [];
    for (const t of trailList) {
      const st = await c.trail.send(new trail.GetTrailStatusCommand({ Name: t.TrailARN }));
      out.push({ type: 'trail', id: t.TrailARN, name: t.Name, region: t.HomeRegion, multiRegion: !!t.IsMultiRegionTrail, organization: !!t.IsOrganizationTrail, logging: !!st.IsLogging, validation: !!t.LogFileValidationEnabled });
    }
    return out;
  }],
];

function parseCredentialReport(csv) {
  const [head, ...lines] = csv.trim().split('\n').map((l) => l.trim().split(','));
  const date = (v) => (/^\d{4}-/.test(v || '') ? v : null);
  return lines.map((l) => {
    const r = Object.fromEntries(head.map((h, i) => [h, l[i]]));
    return {
      type: 'iamuser', id: r.arn, name: r.user === '<root_account>' ? 'root' : r.user, root: r.user === '<root_account>',
      password: r.password_enabled === 'true', passwordLastUsed: date(r.password_last_used), mfa: r.mfa_active === 'true',
      keys: [1, 2].filter((n) => r[`access_key_${n}_active`] === 'true').map((n) => ({ rotated: date(r[`access_key_${n}_last_rotated`]), lastUsed: date(r[`access_key_${n}_last_used_date`]) })),
    };
  });
}

function awsClients(credentials, region) {
  const o = { region, credentials, maxAttempts: 6 };
  return {
    ec2: new ec2.EC2Client(o), elb: new elb.ElasticLoadBalancingV2Client(o), rds: new rds.RDSClient(o), guardduty: new guard.GuardDutyClient(o),
    iam: new iam.IAMClient(o), s3: new s3.S3Client({ ...o, followRegionRedirects: true }), s3control: new s3control.S3ControlClient(o), trail: new trail.CloudTrailClient(o),
    close() { for (const c of Object.values(this)) c.destroy?.(); },
  };
}

// `wanted`: the regions to read, or [] for all that the account has enabled.
async function collect({ account, role, credentials, wanted = [], clients = awsClients }) {
  await credentials(); // a role that cannot be used fails here, once
  const resources = [];
  const errors = [];
  const attempt = async (types, region, fn) => {
    try {
      for (const r of await fn()) resources.push({ ...r, region: r.region || region });
    } catch (err) {
      if (err.signedOut) throw err;
      errors.push({ region, types, error: `${err.name || 'Error'}: ${String(err.message || '').slice(0, 300)}` });
    }
  };

  const home = clients(credentials, wanted[0] || HOME);
  let regions = wanted;
  try {
    if (!regions.length) {
      const r = await home.ec2.send(new ec2.DescribeRegionsCommand({}));
      regions = r.Regions.map((x) => x.RegionName).sort();
    }
    for (const [types, fn] of GLOBAL) await attempt(types, 'global', () => fn(home, account.id));
  } finally {
    home.close();
  }
  await pool(regions, REGIONS_AT_ONCE, async (region) => {
    const c = clients(credentials, region);
    try {
      for (const [types, service, fn] of REGIONAL) await attempt(types, region, () => fn(c[service], region));
    } finally {
      c.close();
    }
  });
  // Nothing at all could be read: that is a failure, not an empty account.
  if (!resources.length && errors.length) throw new Error(`The role ${role} could not read anything. First error: ${errors[0].error}`);
  resources.sort((a, b) => a.type.localeCompare(b.type) || a.region.localeCompare(b.region) || a.id.localeCompare(b.id));
  return { version: VERSION, account: { id: account.id, name: account.name }, role, takenAt: new Date().toISOString(), regions, errors, resources };
}

module.exports = { VERSION, collect, pool, parseCredentialReport, sgRules, awsClients };
