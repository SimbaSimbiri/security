# Internet Privacy Lab — Ray Simbiri

## 1. Setup

I used Firefox on Windows to load **https://www.nytimes.com/** and compared two captures of the same page: one with Firefox DNS-over-HTTPS (DoH) turned off and a second with Firefox's **Max Protection** DoH setting using Cloudflare. I chose a major news site because a single page can load material from the publisher and several outside services. I did not intentionally open other websites during the captures, although applications running in the background could still generate network traffic.

To reduce cached lookups, I cleared Firefox's cached files and internal DNS cache (`about:networking#dns`) and flushed the Windows resolver cache (`ipconfig /flushdns`) before recording. I closed Chrome and Edge to limit unrelated browser activity. In Wireshark, I started a capture on my active network interface *before* navigating to the page, allowed the page to load, then stopped the capture. For the plaintext experiment I applied the **`dns` display filter** and exported **Displayed packets** as `dns.pcap`. The original full capture was retained separately from the DNS-only export. The exported file contains 1,155 DNS packets, including both DNS queries and their responses; it is not a full browsing-traffic capture.

The plaintext DNS requests came from local address `10.0.0.88` and were sent to `75.75.75.75` and `75.75.76.76`, Comcast/Xfinity's recursive DNS resolvers. The full plaintext capture lasted approximately **105.3 seconds**, compared with **65.3 seconds** for the DoH repeat. These unequal windows mean I use packet counts to characterize what was captured, not to compare browsing speed or make a controlled claim about how much traffic each mode generates.

## 2. Unencrypted DNS Capture

I extracted the `dns.qry.name` values from DNS questions, preserved their first-observed order, and deduplicated exact hostnames. Multiple `A`, `AAAA`, or `HTTPS` record questions for the same name count as one distinct hostname. I observed **601 DNS questions** across **255 distinct hostnames**: **372 `A`**, **228 `HTTPS` (DNS record type 65)**, and **one `AAAA`**. One `A` query was transported over TCP; the other DNS questions were carried over UDP. The `HTTPS` DNS record type does not mean the DNS transport itself was encrypted.

These are all the distinct names captured in the measurement window, including some apparent Windows/background activity. The trace alone does not establish that Firefox or the NYTimes page initiated every lookup.

```text
www.google.com
www.nytimes.com
nytimes.map.fastly.net
g1.nyt.com
www.datadoghq-browser-agent.com
static01.nytimes.com
static01.nyt.com
www.googletagmanager.com
a.et.nytimes.com
eg.nytimes.com
securepubads.g.doubleclick.net
als-svc.nytimes.com
launchpad-wrapper.privacymanager.io
region-selector.nyti.nytimes.com
vp.nyt.com
rumcdn.geoedge.be
warp.media.net
c.amazon-adsystem.com
d1ykf07e75w7ss.cloudfront.net
samizdat-graphql.nytimes.com
dd.nytimes.com
sb.scorecardresearch.com
dd.nytimes.com.first-party-js.datadome.co
mobile.events.data.microsoft.com
ecs.office.com
config.aps.amazon-adsystem.com
purr.nytimes.com
a.nytimes.com
pay.google.com
server.events.data.microsoft.com
substrate.office.com
ocsp.digicert.com
www.gstatic.com
static.chartbeat.com
a1.nyt.com
cdn.brandmetrics.com
gum.criteo.com
d3f7zc5bbfci5.cloudfront.net
in-ftd-269.us5.vip.prod.criteo.com
web-banner.ads.aps.amazon-adsystem.com
phx.bmtrcs.com
af9cc280c6cc457f5dee87c0a4a832a3.safeframe.googlesyndication.com
htlb.casalemedia.com
prebid.media.net
fastlane.rubiconproject.com
tlx.3lift.com
rtb.openx.net
tagged-by.rubiconproject.net.akadns.net
us-east-tlx.3lift.com
pnytimes.chartbeat.net
ad.doubleclick.net
5290727.fls.doubleclick.net
dart.l.doubleclick.net
hbxlp.media.net
grid-bidder.criteo.com
hbopenbid.pubmatic.com
dnacdn.net
in-ftd-170.us5.vip.prod.criteo.com
gob-pairb-nje1.pubmnet.com
fonts.googleapis.com
tpc.googlesyndication.com
cdn.doubleverify.com
pagead2.googlesyndication.com
tag.researchnow.com
collector.brandmetrics.com
a1241.dsct.akamai.net
d1d95dev3v7dza.cloudfront.net
adservice.google.com
tps.doubleverify.com
fonts.gstatic.com
nyt-dti-prd-staticjs.storage.googleapis.com
maestro-ue1.tps.dv.tech
s.amazon-adsystem.com
d3dkfj7qvqdkbe.cloudfront.net
accounts.google.com
play.google.com
tpsc-ue1.doubleverify.com
hbx.media.net
eb2.3lift.com
eus.rubiconproject.com
js-sec.indexww.com
ads.pubmatic.com
nytimes-d.openx.net
us-east-eb2.3lift.com
www.msftconnecttest.com
ssum-sec.casalemedia.com
ssp.wp.pl
match.adsrvr.org
dsum-sec.casalemedia.com
ups.analytics.yahoo.com
cm.g.doubleclick.net
bttrack.com
e6603.g.akamaiedge.net
e8960.b.akamaiedge.net
b1sync.outbrain.com
ad.turn.com
cdn.indexww.com
video.nyt.com
cs.media.net
chidc2.outbrain.org
presentation-iad2.turn.com
p.rfihub.com
px.ads.linkedin.com
pbs.yahoo.com
i.liadm.com
pxl.iqm.com
sync.srv.stackadapt.com
bh.contextweb.com
x.bidswitch.net
medianet-match.dotomi.com
creativecdn.com
match.deepintent.com
rtb.mfadsrvr.com
sync.1rx.io
pixel-sync.sitescout.com
www.linkedin.com.cdn.cloudflare.net
edge-prebid-pbs.g03.yahoodns.net
a-us-west.rfihub.com.akadns.net
bfp.global.dual.dotomi.weighted.com.akadns.net
m.deepintent.com
user-data-us-east.bidswitch.net
dorpat-stable-us-east1.pumpkin.uverse.iponweb.net
sync-use.1rx.io
ma2-direct-bgp.contextweb.com
idaas-ext.cph.liveintent.com
c21lg-d.media.net
tps-ue1.doubleverify.com
e607.d.akamaiedge.net
wt.rqtrk.eu
sync.bfmio.com
partners.tremorhub.com
rtb-csync.smartadserver.com
sync.outbrain.com
sync.aniview.com
idsync.rlcdn.com
image6.pubmatic.com
sync.taboola.com
us-u.openx.net
s.ad.smaato.net
bpi.rtactivate.com
rtactivateloadbalancer-2076579973.us-east-1.elb.amazonaws.com
am-vip001.taboola.com
s-us-east4.ad.smaato.net
adserver-part-794439753.us-east-1.elb.amazonaws.com
syncgcp.bfmio.com
sync-sc-main-was.aniview.com
pugm-nje1.pubmnet.com
dcs-ups.g03.yahoodns.net
pixel.tapad.com
contextual.media.net
rtb-csync-use1.smartadserver.com
cms.quantserve.com
pixel.rubiconproject.com
u.openx.net
crb.kargo.com
qvdt3feo.com
global.px.quantserve.com
pixel.rubiconproject.net.akadns.net
sync.targeting.unrulymedia.com
match.prod.bidr.io
www.temu.com
cm.ctnsnet.com
trace.mediago.io
sync.mathtag.com
pixel.ord-iad.mathtag.com
gw-cp-us-isp.temu.com
token.rubiconproject.com
dsum.casalemedia.com
he.lijit.com
thrtle.com
pippio.com
he.aws.lijit.com
simage2.pubmatic.com
ut.pubmatic.com
nje1pugpairb.pubmatic.com
ow-nje1.pubmatic.com
aa.agkn.com
aax-eu.amazon-adsystem.com
id.rlcdn.com
d20qwf0wrdtevy.cloudfront.net
d84f81b5unxi1.cloudfront.net
capi.connatix.com
sync.springserve.com
ag.gbc.criteo.com
gem.gbc.criteo.com
capi.connatix.com.cdn.cloudflare.net
gbc1.us5.us.criteo.com
gbc0.us5.us.criteo.com
sync.a-mo.net
ce.lijit.com
i6.liadm.com
um.simpli.fi
dis.criteo.com
dpm.demdex.net
ash-prebid.a-mx.net
haproxy-us-east-1.adv.lijit.com
idaas6.cph.liveintent.com
in-ftd-275.us5.vip.prod.criteo.com
dcs-public-edge-va6-158015560.us-east-1.elb.amazonaws.com
image2.pubmatic.com
image4.pubmatic.com
spug-vac.pubmnet.com
media-net-cookie-sync.claritas.com
k8s-audience-9ed4d2163c-453494701.us-west-2.elb.amazonaws.com
secure.adnxs.com
cs.admanmedia.com
tr.blismedia.com
t.adx.opera.com
trace.us.rtbwise.com
go.mediagotechnology.com
ib.anycast.adnxs.com
outspot2-ams.adx.opera.com
cms.analytics.yahoo.com
c1.adform.net
user-sync.fwmrm.net
pubmatic-match.dotomi.com
pixel.onaudience.com
uipglob.semasio.net
simage4.pubmatic.com
track.adformnet.akadns.net
sfxnaeda.fwgtm.akadns.net
uipus.semasio.net
ssp-sync.criteo.com
wp.pl
ipv6.msftconnecttest.com
in-ftd-104.us5.vip.prod.criteo.com
target.digitalaudience.io
da-pro-ecslo-7lynwoceilks-2110325008.us-east-1.elb.amazonaws.com
sg.semasio.net
su.semasio.net
status.rapidssl.com
bidberry.net
ib.adnxs.com
sync.crwdcntrl.net
edge-bcp-lb-stack-bcp-lb-1951528953.us-east-1.elb.amazonaws.com
www.wp.pl
t.oa.opera.com
d.turn.com
audiencepixelservice-iad1.turn.com
onetag-sys.com
ep1.adtrafficquality.google
platform.iteratehq.com
dns.msftncsi.com
rtd-tm.everesttech.net
sync.ipredictive.com
sync-tm.everesttech.net
beacon.lynx.cognitivlabs.com
rtb.adentifi.com
sync.p7cloud.net
ep2.adtrafficquality.google
h2.shared.global.fastly.net
lynx-prod-beacon-alb-498367235.us-east-1.elb.amazonaws.com
wins.rtb.cadent.app
d1m95odpb3fzas.cloudfront.net
iteratehq.com
```

In particular, Wireshark displayed plaintext requests for `securepubads.g.doubleclick.net`:

```text
Display filter: dns.qry.name == "securepubads.g.doubleclick.net"
Frame 991   10.0.0.88    → 75.75.75.75  DNS query, type HTTPS
Frame 992   10.0.0.88    → 75.75.75.75  DNS query, type A
Frame 1119  75.75.75.75 → 10.0.0.88    DNS response, type HTTPS
Frame 1120  75.75.75.75 → 10.0.0.88    DNS response, type A
```

![Plaintext DNS query and response for DoubleClick](evidence/plaintext-doubleclick.png)

## 3. Domain → Company → First/Third-Party Table

For this table I count **each fully qualified query name** separately, then group names by the identifiable **service operator or corporate parent**. "First" describes the role of a resource in the NYTimes page load, not necessarily the owner of the underlying hosting infrastructure. For example, `nytimes.map.fastly.net` is a NYTimes-designated resource hosted by Fastly, while `nyt-dti-prd-staticjs.storage.googleapis.com` is a NYTimes-designated resource on Google's storage service. Both are first-party in function, although their infrastructure operators are listed under their own companies.

A "third" label means the hostname is outside the publisher-controlled or specifically NYTimes-designated first-party set. It does **not** establish that the hostname is a tracker, that an HTTPS connection was made to it, or that the NYTimes page caused the request. Microsoft connectivity and some Google lookups could be background requests. For generic CloudFront, Akamai, Cloudflare, and AWS load-balancer hostnames, I identify the infrastructure provider or recoverable branded operator; the DNS name alone often cannot identify its customer. For several smaller ad-tech operators, ownership is a best-supported service attribution rather than verifiable legal registration. The source-linked attribution worksheet is in `data/domain-attribution.csv`.

| Domain (`dns.qry.name`) | Owning company / identifiable operator | First- or third-party |
|---|---|---|
| `www.google.com` | Google/Alphabet | third |
| `www.nytimes.com` | The New York Times Company | first |
| `nytimes.map.fastly.net` | Fastly | first |
| `g1.nyt.com` | The New York Times Company | first |
| `www.datadoghq-browser-agent.com` | Datadog | third |
| `static01.nytimes.com` | The New York Times Company | first |
| `static01.nyt.com` | The New York Times Company | first |
| `www.googletagmanager.com` | Google/Alphabet | third |
| `a.et.nytimes.com` | The New York Times Company | first |
| `eg.nytimes.com` | The New York Times Company | first |
| `securepubads.g.doubleclick.net` | Google/Alphabet | third |
| `als-svc.nytimes.com` | The New York Times Company | first |
| `launchpad-wrapper.privacymanager.io` | Sourcepoint | third |
| `region-selector.nyti.nytimes.com` | The New York Times Company | first |
| `vp.nyt.com` | The New York Times Company | first |
| `rumcdn.geoedge.be` | GeoEdge | third |
| `warp.media.net` | Media.net | third |
| `c.amazon-adsystem.com` | Amazon | third |
| `d1ykf07e75w7ss.cloudfront.net` | Amazon | third |
| `samizdat-graphql.nytimes.com` | The New York Times Company | first |
| `dd.nytimes.com` | The New York Times Company | first |
| `sb.scorecardresearch.com` | Comscore | third |
| `dd.nytimes.com.first-party-js.datadome.co` | DataDome | third |
| `mobile.events.data.microsoft.com` | Microsoft | third |
| `ecs.office.com` | Microsoft | third |
| `config.aps.amazon-adsystem.com` | Amazon | third |
| `purr.nytimes.com` | The New York Times Company | first |
| `a.nytimes.com` | The New York Times Company | first |
| `pay.google.com` | Google/Alphabet | third |
| `server.events.data.microsoft.com` | Microsoft | third |
| `substrate.office.com` | Microsoft | third |
| `ocsp.digicert.com` | DigiCert | third |
| `www.gstatic.com` | Google/Alphabet | third |
| `static.chartbeat.com` | Chartbeat | third |
| `a1.nyt.com` | The New York Times Company | first |
| `cdn.brandmetrics.com` | Brand Metrics | third |
| `gum.criteo.com` | Criteo | third |
| `d3f7zc5bbfci5.cloudfront.net` | Amazon | third |
| `in-ftd-269.us5.vip.prod.criteo.com` | Criteo | third |
| `web-banner.ads.aps.amazon-adsystem.com` | Amazon | third |
| `phx.bmtrcs.com` | Brand Metrics | third |
| `af9cc280c6cc457f5dee87c0a4a832a3.safeframe.googlesyndication.com` | Google/Alphabet | third |
| `htlb.casalemedia.com` | Index Exchange | third |
| `prebid.media.net` | Media.net | third |
| `fastlane.rubiconproject.com` | Magnite | third |
| `tlx.3lift.com` | TripleLift | third |
| `rtb.openx.net` | OpenX | third |
| `tagged-by.rubiconproject.net.akadns.net` | Magnite | third |
| `us-east-tlx.3lift.com` | TripleLift | third |
| `pnytimes.chartbeat.net` | Chartbeat | third |
| `ad.doubleclick.net` | Google/Alphabet | third |
| `5290727.fls.doubleclick.net` | Google/Alphabet | third |
| `dart.l.doubleclick.net` | Google/Alphabet | third |
| `hbxlp.media.net` | Media.net | third |
| `grid-bidder.criteo.com` | Criteo | third |
| `hbopenbid.pubmatic.com` | PubMatic | third |
| `dnacdn.net` | Criteo | third |
| `in-ftd-170.us5.vip.prod.criteo.com` | Criteo | third |
| `gob-pairb-nje1.pubmnet.com` | PubMatic | third |
| `fonts.googleapis.com` | Google/Alphabet | third |
| `tpc.googlesyndication.com` | Google/Alphabet | third |
| `cdn.doubleverify.com` | DoubleVerify | third |
| `pagead2.googlesyndication.com` | Google/Alphabet | third |
| `tag.researchnow.com` | Dynata | third |
| `collector.brandmetrics.com` | Brand Metrics | third |
| `a1241.dsct.akamai.net` | Akamai Technologies | third |
| `d1d95dev3v7dza.cloudfront.net` | Amazon | third |
| `adservice.google.com` | Google/Alphabet | third |
| `tps.doubleverify.com` | DoubleVerify | third |
| `fonts.gstatic.com` | Google/Alphabet | third |
| `nyt-dti-prd-staticjs.storage.googleapis.com` | Google/Alphabet | first |
| `maestro-ue1.tps.dv.tech` | DoubleVerify | third |
| `s.amazon-adsystem.com` | Amazon | third |
| `d3dkfj7qvqdkbe.cloudfront.net` | Amazon | third |
| `accounts.google.com` | Google/Alphabet | third |
| `play.google.com` | Google/Alphabet | third |
| `tpsc-ue1.doubleverify.com` | DoubleVerify | third |
| `hbx.media.net` | Media.net | third |
| `eb2.3lift.com` | TripleLift | third |
| `eus.rubiconproject.com` | Magnite | third |
| `js-sec.indexww.com` | Index Exchange | third |
| `ads.pubmatic.com` | PubMatic | third |
| `nytimes-d.openx.net` | OpenX | third |
| `us-east-eb2.3lift.com` | TripleLift | third |
| `www.msftconnecttest.com` | Microsoft | third |
| `ssum-sec.casalemedia.com` | Index Exchange | third |
| `ssp.wp.pl` | Wirtualna Polska Holding | third |
| `match.adsrvr.org` | The Trade Desk | third |
| `dsum-sec.casalemedia.com` | Index Exchange | third |
| `ups.analytics.yahoo.com` | Yahoo | third |
| `cm.g.doubleclick.net` | Google/Alphabet | third |
| `bttrack.com` | Simpli.fi | third |
| `e6603.g.akamaiedge.net` | Akamai Technologies | third |
| `e8960.b.akamaiedge.net` | Akamai Technologies | third |
| `b1sync.outbrain.com` | Teads | third |
| `ad.turn.com` | Nexxen | third |
| `cdn.indexww.com` | Index Exchange | third |
| `video.nyt.com` | The New York Times Company | first |
| `cs.media.net` | Media.net | third |
| `chidc2.outbrain.org` | Teads | third |
| `presentation-iad2.turn.com` | Nexxen | third |
| `p.rfihub.com` | Zeta Global | third |
| `px.ads.linkedin.com` | Microsoft | third |
| `pbs.yahoo.com` | Yahoo | third |
| `i.liadm.com` | LiveIntent | third |
| `pxl.iqm.com` | IQM | third |
| `sync.srv.stackadapt.com` | StackAdapt | third |
| `bh.contextweb.com` | PulsePoint | third |
| `x.bidswitch.net` | Criteo | third |
| `medianet-match.dotomi.com` | Publicis Groupe | third |
| `creativecdn.com` | Criteo | third |
| `match.deepintent.com` | DeepIntent | third |
| `rtb.mfadsrvr.com` | Criteo | third |
| `sync.1rx.io` | Nexxen | third |
| `pixel-sync.sitescout.com` | Basis Technologies | third |
| `www.linkedin.com.cdn.cloudflare.net` | Microsoft | third |
| `edge-prebid-pbs.g03.yahoodns.net` | Yahoo | third |
| `a-us-west.rfihub.com.akadns.net` | Zeta Global | third |
| `bfp.global.dual.dotomi.weighted.com.akadns.net` | Publicis Groupe | third |
| `m.deepintent.com` | DeepIntent | third |
| `user-data-us-east.bidswitch.net` | Criteo | third |
| `dorpat-stable-us-east1.pumpkin.uverse.iponweb.net` | Criteo | third |
| `sync-use.1rx.io` | Nexxen | third |
| `ma2-direct-bgp.contextweb.com` | PulsePoint | third |
| `idaas-ext.cph.liveintent.com` | LiveIntent | third |
| `c21lg-d.media.net` | Media.net | third |
| `tps-ue1.doubleverify.com` | DoubleVerify | third |
| `e607.d.akamaiedge.net` | Akamai Technologies | third |
| `wt.rqtrk.eu` | Roq.ad | third |
| `sync.bfmio.com` | Beachfront Media | third |
| `partners.tremorhub.com` | Nexxen | third |
| `rtb-csync.smartadserver.com` | Equativ | third |
| `sync.outbrain.com` | Teads | third |
| `sync.aniview.com` | Aniview | third |
| `idsync.rlcdn.com` | Publicis Groupe | third |
| `image6.pubmatic.com` | PubMatic | third |
| `sync.taboola.com` | Taboola | third |
| `us-u.openx.net` | OpenX | third |
| `s.ad.smaato.net` | Smaato | third |
| `bpi.rtactivate.com` | Semcasting (via RTActivate) | third |
| `rtactivateloadbalancer-2076579973.us-east-1.elb.amazonaws.com` | Amazon | third |
| `am-vip001.taboola.com` | Taboola | third |
| `s-us-east4.ad.smaato.net` | Smaato | third |
| `adserver-part-794439753.us-east-1.elb.amazonaws.com` | Amazon | third |
| `syncgcp.bfmio.com` | Beachfront Media | third |
| `sync-sc-main-was.aniview.com` | Aniview | third |
| `pugm-nje1.pubmnet.com` | PubMatic | third |
| `dcs-ups.g03.yahoodns.net` | Yahoo | third |
| `pixel.tapad.com` | Tapad | third |
| `contextual.media.net` | Media.net | third |
| `rtb-csync-use1.smartadserver.com` | Equativ | third |
| `cms.quantserve.com` | Quantcast | third |
| `pixel.rubiconproject.com` | Magnite | third |
| `u.openx.net` | OpenX | third |
| `crb.kargo.com` | Kargo | third |
| `qvdt3feo.com` | StackAdapt | third |
| `global.px.quantserve.com` | Quantcast | third |
| `pixel.rubiconproject.net.akadns.net` | Magnite | third |
| `sync.targeting.unrulymedia.com` | Nexxen | third |
| `match.prod.bidr.io` | Comcast (FreeWheel) | third |
| `www.temu.com` | PDD Holdings (Temu) | third |
| `cm.ctnsnet.com` | Publicis Groupe | third |
| `trace.mediago.io` | Mediago | third |
| `sync.mathtag.com` | Infillion | third |
| `pixel.ord-iad.mathtag.com` | Infillion | third |
| `gw-cp-us-isp.temu.com` | PDD Holdings (Temu) | third |
| `token.rubiconproject.com` | Magnite | third |
| `dsum.casalemedia.com` | Index Exchange | third |
| `he.lijit.com` | Sovrn | third |
| `thrtle.com` | Throtle | third |
| `pippio.com` | Publicis Groupe | third |
| `he.aws.lijit.com` | Sovrn | third |
| `simage2.pubmatic.com` | PubMatic | third |
| `ut.pubmatic.com` | PubMatic | third |
| `nje1pugpairb.pubmatic.com` | PubMatic | third |
| `ow-nje1.pubmatic.com` | PubMatic | third |
| `aa.agkn.com` | TransUnion | third |
| `aax-eu.amazon-adsystem.com` | Amazon | third |
| `id.rlcdn.com` | Publicis Groupe | third |
| `d20qwf0wrdtevy.cloudfront.net` | Amazon | third |
| `d84f81b5unxi1.cloudfront.net` | Amazon | third |
| `capi.connatix.com` | Connatix | third |
| `sync.springserve.com` | Magnite | third |
| `ag.gbc.criteo.com` | Criteo | third |
| `gem.gbc.criteo.com` | Criteo | third |
| `capi.connatix.com.cdn.cloudflare.net` | Connatix | third |
| `gbc1.us5.us.criteo.com` | Criteo | third |
| `gbc0.us5.us.criteo.com` | Criteo | third |
| `sync.a-mo.net` | AdaptMX | third |
| `ce.lijit.com` | Sovrn | third |
| `i6.liadm.com` | LiveIntent | third |
| `um.simpli.fi` | Simpli.fi | third |
| `dis.criteo.com` | Criteo | third |
| `dpm.demdex.net` | Adobe | third |
| `ash-prebid.a-mx.net` | AdaptMX | third |
| `haproxy-us-east-1.adv.lijit.com` | Sovrn | third |
| `idaas6.cph.liveintent.com` | LiveIntent | third |
| `in-ftd-275.us5.vip.prod.criteo.com` | Criteo | third |
| `dcs-public-edge-va6-158015560.us-east-1.elb.amazonaws.com` | Amazon | third |
| `image2.pubmatic.com` | PubMatic | third |
| `image4.pubmatic.com` | PubMatic | third |
| `spug-vac.pubmnet.com` | PubMatic | third |
| `media-net-cookie-sync.claritas.com` | Claritas | third |
| `k8s-audience-9ed4d2163c-453494701.us-west-2.elb.amazonaws.com` | Amazon | third |
| `secure.adnxs.com` | Microsoft | third |
| `cs.admanmedia.com` | Adman Media | third |
| `tr.blismedia.com` | Blis | third |
| `t.adx.opera.com` | Opera | third |
| `trace.us.rtbwise.com` | SparkV International (RTBWise) | third |
| `go.mediagotechnology.com` | Mediago | third |
| `ib.anycast.adnxs.com` | Microsoft | third |
| `outspot2-ams.adx.opera.com` | Opera | third |
| `cms.analytics.yahoo.com` | Yahoo | third |
| `c1.adform.net` | Adform | third |
| `user-sync.fwmrm.net` | Comcast (FreeWheel) | third |
| `pubmatic-match.dotomi.com` | Publicis Groupe | third |
| `pixel.onaudience.com` | Cloud Technologies | third |
| `uipglob.semasio.net` | Samba (Semasio) | third |
| `simage4.pubmatic.com` | PubMatic | third |
| `track.adformnet.akadns.net` | Adform | third |
| `sfxnaeda.fwgtm.akadns.net` | Comcast (FreeWheel) | third |
| `uipus.semasio.net` | Samba (Semasio) | third |
| `ssp-sync.criteo.com` | Criteo | third |
| `wp.pl` | Wirtualna Polska Holding | third |
| `ipv6.msftconnecttest.com` | Microsoft | third |
| `in-ftd-104.us5.vip.prod.criteo.com` | Criteo | third |
| `target.digitalaudience.io` | digitalAudience | third |
| `da-pro-ecslo-7lynwoceilks-2110325008.us-east-1.elb.amazonaws.com` | Amazon | third |
| `sg.semasio.net` | Samba (Semasio) | third |
| `su.semasio.net` | Samba (Semasio) | third |
| `status.rapidssl.com` | DigiCert | third |
| `bidberry.net` | BidBerry | third |
| `ib.adnxs.com` | Microsoft | third |
| `sync.crwdcntrl.net` | Lotame | third |
| `edge-bcp-lb-stack-bcp-lb-1951528953.us-east-1.elb.amazonaws.com` | Amazon | third |
| `www.wp.pl` | Wirtualna Polska Holding | third |
| `t.oa.opera.com` | Opera | third |
| `d.turn.com` | Nexxen | third |
| `audiencepixelservice-iad1.turn.com` | Nexxen | third |
| `onetag-sys.com` | OneTag | third |
| `ep1.adtrafficquality.google` | Google/Alphabet | third |
| `platform.iteratehq.com` | Iterate | third |
| `dns.msftncsi.com` | Microsoft | third |
| `rtd-tm.everesttech.net` | Adobe | third |
| `sync.ipredictive.com` | Viant | third |
| `sync-tm.everesttech.net` | Adobe | third |
| `beacon.lynx.cognitivlabs.com` | Cognitiv | third |
| `rtb.adentifi.com` | Cadent | third |
| `sync.p7cloud.net` | ArcSpan | third |
| `ep2.adtrafficquality.google` | Google/Alphabet | third |
| `h2.shared.global.fastly.net` | Fastly | third |
| `lynx-prod-beacon-alb-498367235.us-east-1.elb.amazonaws.com` | Amazon | third |
| `wins.rtb.cadent.app` | Cadent | third |
| `d1m95odpb3fzas.cloudfront.net` | Amazon | third |
| `iteratehq.com` | Iterate | third |

**Counts.** The capture contains **255 distinct queried hostnames**; **17** are classified as first-party and **238** as third-party relative to the publisher using the rule above. After grouping affiliated products and services under the listed parent/operator names, the table represents **74 distinct company/operator groups**. This is an *attributed-operator count*, not proof that 74 organizations each received a separate DNS query directly. Only the recursive resolver is directly evidenced as the recipient of the client DNS messages in this capture. A cache hit may prevent an authoritative server from receiving a request, and a DNS question alone does not prove that the corresponding website was contacted.

My grouping merges services that share an identifiable owner: Google advertising and fonts under Google/Alphabet; `casalemedia.com` with `indexww.com` under Index Exchange; `rubiconproject.com` and SpringServe under Magnite; `outbrain.com` under Teads; `rlcdn.com` and Dotomi under Publicis Groupe; `mathtag.com` under Infillion; and `adentifi.com` with `cadent.app` under Cadent. I identified `bpi.rtactivate.com` as a Semcasting-associated pixel based on Zeta's published DSP pixel examples, although that evidence does not independently establish domain-registration ownership. The count uses an operating-company convention, not an ultimate-investor or private-equity ownership convention.

## 4. Who Can See Your Activity & Concerns

**My recursive resolver.** The client sent readable DNS questions to Comcast/Xfinity addresses `75.75.75.75` and `75.75.76.76`. Those resolvers can associate queried names with the querying network connection and, if they retain logs, build a history of lookups. This is the clearest observer directly established by the plaintext DNS packets. Those queries included the publisher (`www.nytimes.com`) and ad services such as `securepubads.g.doubleclick.net`, `ads.pubmatic.com`, and `sync.taboola.com`.

**The ISP and local network path.** My ISP, network operator, and any actor positioned to observe the unencrypted DNS traffic can learn the queried hostnames because port-53 DNS question fields were not encrypted. A device merely connected to the same WPA2/WPA3 Wi-Fi network cannot necessarily inspect another user's unicast packets; an on-path position, compromised router, or other traffic visibility would be required. This is a potential exposure to shared-network administrators or attackers with the relevant access, not proof that every nearby Wi-Fi user saw my queries. An ISP with access to DNS or network metadata could potentially aggregate site-interest data over time; the capture does not prove that it sells or retains such data.

**The New York Times.** The site itself can know that a browser requested its pages and resources and may collect first-party analytics. The DNS questions for `www.nytimes.com`, `g1.nyt.com`, and `a.et.nytimes.com` establish that these names were looked up. DNS alone does not reveal which article I read or what data was sent in HTTPS requests.

**Advertising, measurement, and identity vendors.** The capture contains Google/DoubleClick (`securepubads.g.doubleclick.net`), Amazon Ads (`c.amazon-adsystem.com`), PubMatic (`ads.pubmatic.com`), Criteo (`gum.criteo.com`), and LiveRamp-associated identity domains (`idsync.rlcdn.com`), among others. The varied `sync`, `match`, `pixel`, and `bidder` names are consistent with advertising auctions and audience matching, raising concerns about cross-site identifiers, profiling, and the number of intermediaries involved in one page view. These operators can potentially see direct requests to their services; they are not necessarily handed my original DNS queries by Comcast, and I cannot infer personal data transfer from DNS names alone.

**Analytics and delivery providers.** Chartbeat (`pnytimes.chartbeat.net`) and Datadog (`www.datadoghq-browser-agent.com`) are examples of measurement/observability infrastructure. Their privacy implications concern audience statistics, usage patterns, and diagnostic events rather than necessarily cross-site ad bidding. Fastly, Amazon CloudFront, and Akamai appear as delivery infrastructure; they may process IP addresses and request metadata while serving resources but are not equivalent to trackers simply by appearing in DNS. Microsoft connectivity names are particularly likely to reflect unrelated activity rather than publisher integrations.

The privacy concern therefore depends on both **who operates the service** and **what actually happens after the DNS lookup**. The capture shows the exposure surface, not a complete record of collection, retention, or onward sharing by each company.

## 5. Encrypted DNS Repeat

I repeated the NYTimes load using Firefox with DNS-over-HTTPS set to **Max Protection** and **Cloudflare** selected. I cleared local caches again and captured the same type of network traffic. Instead of sending browser DNS names directly in plaintext to Comcast's resolver, Firefox established an encrypted connection to the Cloudflare resolver endpoint `mozilla.cloudflare-dns.com`, at `172.64.41.4`.

**Observed difference between captures:**

| Measurement | Plaintext DNS | DoH enabled |
|---|---:|---:|
| Full-capture packets | 70,895 | 51,009 |
| Full-capture duration | 105.3 s | 65.3 s |
| Packets matching `dns` | 1,155 | 6 |
| DNS questions shown in plaintext | 601 | 3 |
| Distinct plaintext queried hostnames | 255 | 2 |
| Plaintext NYTimes-related questions | Observed | None observed |
| QUIC (UDP/443) packets to `172.64.41.4` | 0 | 1,328 |

The ordinary `dns` filter in the DoH capture did **not** show zero packets for the whole computer. It displayed three queries and three responses unrelated by hostname to NYTimes:

```text
Display filter: dns && dns.flags.response == 0
Frame 106    10.0.0.88 → 75.75.75.75  A  bingwallpaperimages.microsoft.com
Frame 4870   10.0.0.88 → 75.75.75.75  A  inputsuggestions.msdxcdn.microsoft.com
Frame 15208  10.0.0.88 → 75.75.75.75  A  inputsuggestions.msdxcdn.microsoft.com
```

![Residual Microsoft DNS queries during the DoH capture](evidence/doh-remaining-dns.png)

Conversely, Wireshark showed protected QUIC traffic over **UDP/443** between `10.0.0.88` and `172.64.41.4` when I applied the following filter:

```text
Display filter: ip.addr == 172.64.41.4 && udp.port == 443
Matched frames: 1,328 (519 outgoing; 809 incoming)
Example: frame 2674, 10.0.0.88:61349 → 172.64.41.4:443, QUIC protected payload
TLS SNI example: frame 47, destination 172.64.41.4, mozilla.cloudflare-dns.com
```

![Encrypted QUIC connection to the Mozilla Cloudflare resolver endpoint](evidence/doh-resolver-quic.png)

The endpoint name and Firefox DoH configuration, together with encrypted QUIC traffic and the absence of corresponding plaintext page DNS queries, support the interpretation that Firefox's name resolution moved into DoH over HTTP/3. Individual DNS questions cannot be extracted from the encrypted payload using this capture. I did not determine the originating processes for the Microsoft-related exceptions, so I treat them as **consistent with background activity**, not as proven to originate outside Firefox.

After enabling DoH, a passive observer of the local/ISP path can still see the connection to Cloudflare and the IP destinations of subsequent HTTPS connections, but cannot directly read the DNS questions carried inside the DoH connection. Cloudflare, as the selected resolver, can process the requested names. The sites and third-party servers that actually receive subsequent HTTPS requests can still observe their respective connections.

## 6. Privacy Tradeoffs: ISP vs Resolver Trust, SNI, ECH

**Trust shift.** With plaintext DNS, the visible requests went to Comcast/Xfinity's recursive resolver, and on-path observers could inspect the query names. With Firefox DoH, Cloudflare becomes the configured browser DNS resolver. This reduces passive plaintext DNS visibility for that browser, but shifts knowledge of the resolved names toward Cloudflare. It does not mean Cloudflare sees every DNS request by every application on the computer: the three Microsoft-related port-53 queries demonstrate that some system traffic continued using the ordinary resolver. The benefit depends partly on the relative privacy and retention practices of the local network/ISP and the selected DoH provider. Centralizing browser DNS activity is not automatically anonymous or preferable under every threat model.

**SNI remains readable in my capture.** A TLS ClientHello may contain the requested hostname in a plaintext Server Name Indication extension when ECH is not effectively protecting it. I extracted `tls.handshake.extensions_server_name` from the **DoH full capture**, which produced, among others:

```text
Frame 47    172.64.41.4     mozilla.cloudflare-dns.com
Frame 178   151.101.193.164 www.nytimes.com
Frame 504   151.101.129.164 g1.nyt.com
Frame 540   54.230.84.9    www.datadoghq-browser-agent.com
Frame 599   151.101.193.164 static01.nytimes.com
Frame 4104  142.251.155.155 securepubads.g.doubleclick.net
Frame 4144  13.249.136.91  c.amazon-adsystem.com
Frame 21856 104.18.41.41   px.ads.linkedin.com
```

An observer positioned on the relevant network path could identify `www.nytimes.com` from the displayed SNI even though its DNS question was not readable. The `mozilla.cloudflare-dns.com` SNI reveals the resolver endpoint, not the specific name resolved inside DoH. A destination IP (such as `151.101.193.164`) also remains in the IP header. Because CDNs host many domains, an IP alone may be ambiguous, but it can still support inferences about the service or hosting provider. DoH does not encrypt SNI, the network-layer destination, timing, or packet sizes.

**ECH and a limitation I checked.** Encrypted ClientHello (ECH) can encrypt the *inner* TLS ClientHello, including its true SNI, if the browser and destination successfully negotiate it. It cannot conceal the destination IP or all outer-handshake metadata. To investigate my own trace, I used:

```text
tls.handshake.extension.type == 65037
```

My exported filtered output contained **543 matching packet rows** and **165 distinct readable SNI hostnames**, including `www.nytimes.com` and `securepubads.g.doubleclick.net`. The presence of ECH extension type `65037` does **not**, by itself, prove that real ECH protected those connections. RFC 9849 also describes *ECH GREASE* extensions sent when a client lacks a usable ECH configuration. The readable SNI values show that these hostnames remained exposed in the captured outer handshake; I cannot determine the success status of every attempted ECH negotiation solely from the extension filter. ECH, when successfully negotiated, addresses plaintext disclosure of the real SNI—not the destination IP, nor the resolver's ability to see names it resolves.

## 7. Reflection & Tinkering

My first obstacle came before packet analysis. Chrome and Edge both had **Use secure DNS** disabled, with a message indicating that the browser was managed. I initially wondered whether my personal Google profile had been made organizationally managed, but the restriction could also come from browser/Windows policy. Instead of removing policies or changing the registry without knowing their source, I switched to Firefox, where I could control the DoH setting for both measurements. I also encountered a local tooling issue when `tshark` was not available on PowerShell's PATH, and made its Wireshark installation directory available to the terminal before running the analysis scripts.

The unexpectedly large DNS footprint stood out: **255 distinct hostnames** during a single NYTimes measurement window, representing **74 named service-operator groups** under my attribution method. The domain set included advertising systems, cookie-sync and audience-matching endpoints, not just publisher assets. The more surprising contrast was that changing only the browser's DNS setting nearly eliminated the page-related plaintext lookups while leaving some Microsoft DNS requests visible from the machine. The distinction between an application-level privacy setting and a system-wide security guarantee was more concrete than I expected.

I also checked an AI-assisted interpretation against my own data. The assistant predicted that enabling Firefox DoH should hide the page's normal DNS questions from the `dns` filter, while unrelated background DNS might remain. The trace supported the narrower claim: I saw no plaintext NYTimes questions, three Microsoft-related DNS queries, and 1,328 QUIC packets to the Mozilla Cloudflare resolver endpoint. A second claim—that detecting extension `65037` alone does not establish successful ECH—also held up: the ECH-filtered output still displayed recognizable SNI hostnames. I am therefore reporting what Wireshark showed, without turning those correlations into an unsupported claim about every application's DNS mode or every TLS handshake's ECH outcome.

## 8. (Extra credit) Two-Resolver or Cross-Site Comparison

I used the assignment's **DoH-evidence** comparison variant. Both captures targeted the same website and used Firefox, with the browser's DoH setting changed between runs. The full network windows were not identical in length, so my comparison is of **DNS visibility and resolver traffic**, not bandwidth or performance.

```text
Plaintext condition, dns.qry.name == "securepubads.g.doubleclick.net":
  Frame 991   DNS HTTPS-record question → 75.75.75.75
  Frame 992   DNS A-record question     → 75.75.75.75
  Frames 1119/1120  corresponding plaintext DNS responses

Firefox Cloudflare DoH condition, dns && dns.flags.response == 0:
  Frame 106    A bingwallpaperimages.microsoft.com
  Frame 4870   A inputsuggestions.msdxcdn.microsoft.com
  Frame 15208  A inputsuggestions.msdxcdn.microsoft.com
  No NYTimes/DoubleClick plain-DNS question was observed in this capture.

Firefox Cloudflare DoH condition, ip.addr == 172.64.41.4 && udp.port == 443:
  1,328 encrypted QUIC packets associated with the Cloudflare resolver endpoint
  Frame 2674: 10.0.0.88:61349 → 172.64.41.4:443, protected QUIC payload
  Frame 47:   TLS SNI mozilla.cloudflare-dns.com
```

The two filtered views show why the browser's page-related DNS names moved out of readable port-53 traffic: its DNS resolution used an encrypted connection to the selected resolver. The raw `dns` filter still returned six system-wide packets in the DoH window, so this experiment does **not** meet a literal claim that every plaintext DNS packet disappeared. Instead, it demonstrates the more accurate browser-scoped outcome. The evidence screenshots embedded in Sections 2 and 5 are the filtered views used for this comparison.

## Appendix: AI usage (if any)

I used ChatGPT to explore three privacy questions while planning and interpreting the captures. I checked its explanations against the network traces instead of treating them as evidence on their own.

**1. Does encrypting DNS prevent an ISP from knowing which website I visit?** ChatGPT explained that DoH hides the DNS questions in transit but not necessarily the hostname in the TLS ClientHello or the destination IP address. I checked the DoH capture with `tls.handshake.extensions_server_name`: frame 178 still exposed `www.nytimes.com` to destination `151.101.193.164`, and frame 4104 exposed `securepubads.g.doubleclick.net`. The claim held for these observed connections. It also helped me distinguish protection of DNS queries from anonymity on the network.

**2. If I still see DNS packets after enabling DoH, does that mean Firefox is not using encrypted DNS?** The assistant pointed out that a system-wide capture can contain queries made outside Firefox's DoH path, so a nonempty `dns` filter does not, by itself, demonstrate failure. In my DoH run, the only three plaintext questions were for `bingwallpaperimages.microsoft.com` and `inputsuggestions.msdxcdn.microsoft.com`, while 1,328 QUIC packets connected to `172.64.41.4:443` and frame 47 exposed the resolver name `mozilla.cloudflare-dns.com`. This supports Firefox's use of the encrypted resolver, but I could not identify the process responsible for the Microsoft lookups from these packets alone.

**3. If a TLS handshake contains an ECH extension, is its real SNI necessarily encrypted?** ChatGPT suggested checking extension type `65037`, but cautioned that a matching extension can be ECH GREASE rather than successful ECH negotiation. My TShark filter returned matching packets whose readable SNI included `www.nytimes.com` and `securepubads.g.doubleclick.net`. I compared that result with RFC 9849's explanation of ECH GREASE. I therefore did not count extension matches as proof of effective ECH, and reported the visible hostnames as a limitation of the observed connections.

## References

- [Course Wireshark interpretation guide](https://noise-lab.net/security-course/notes/wireshark-interpretation-guide.html)
- [Comcast: DNS resolver IP addresses](https://corporate.comcast.com/comcast-voices/dnssec)
- [Mozilla: Configure DNS-over-HTTPS in Firefox](https://support.mozilla.org/en-US/kb/dns-over-https)
- [Cloudflare: Configure encrypted DNS in browsers](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/encrypted-dns-browsers/)
- [RFC 9849: TLS Encrypted Client Hello and GREASE](https://www.rfc-editor.org/rfc/rfc9849.html)
- [Zeta DSP: Implementing pixels (DXH Semcasting reference)](https://knowledgebase.zetaglobal.com/pug/implementing-pixels)
- [Novacap: Cadent acquisition of AdTheorent](https://novacapcorp.com/news/closing-of-the-privatization-of-adtheorent-by-cadent/)
- [Publicis Groupe: Completed acquisition of LiveRamp](https://investors.liveramp.com/news-releases/news-release-details/publicis-groupe-completes-liveramp-acquisition-launches)
- [Teads: Corporate naming after Outbrain](https://investors.teads.com/news-releases/news-release-details/outbrain-completes-change-corporate-name-teads)
- [Infillion: MediaMath acquisition](https://infillion.com/blog/mediamath-acquisition/)
- [Samba TV: Acquisition of Semasio](https://samba.com/newsroom/samba-tv-announces-acquisition-of-semasio-strengthening-its-position-in-contextual-targeting)

Additional service-level attribution URLs and qualifications are recorded alongside each hostname in `data/domain-attribution.csv`.
