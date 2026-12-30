/**
 * Which service a credential name belongs to, and where that service is
 * reached. Read by `DestinationJudge` in `effects.ts`. Names and hosts only;
 * no value of a variable is read.
 *
 * A listed service has its documented API hosts here, each matched exactly or
 * as a parent domain. A host is listed only when the vendor itself runs what
 * answers there. A name on which any customer can publish a page, a function
 * or a tunnel is not listed.
 */

export interface CredentialService {
  /** Leading parts of the credential name, joined by `_`. The longest listed one decides. */
  names: readonly string[];
  /** Hosts of the service: the host itself or a subdomain of it. `host/start/` counts only for paths that start so. */
  hosts: readonly string[];
  /** Variables that hold an address of the service and do not share the credential's stem. */
  vars: readonly string[];
  /**
   * Parts of `hosts` that do not count, because the address itself decides which
   * customer takes in the data: a subdomain, `host/start`, `/start` on every
   * host, or a first label with its dot. In a path `*` stands for one segment,
   * `*:x` for one that ends in `:x`, `x*` for one with a literal character after `x`,
   * and `+` for one that is not the service's own key in a variable. As a label of a
   * host `*` stands for one label, `*x` for one that ends in `x`.
   */
  except: readonly string[];
}

const row = (names: string, hosts: string, vars = '', except = ''): CredentialService => {
  const list = (text: string): string[] => text.split(' ').filter(Boolean);
  return { names: list(names), hosts: list(hosts), vars: list(vars), except: list(except) };
};

export const CREDENTIAL_SERVICES: readonly CredentialService[] = [
  // Source hosting
  row('GITHUB GH HOMEBREW_GITHUB_API CR_PAT GHCR', 'github.com api.github.com uploads.github.com githubusercontent.com ghcr.io',
    'GITHUB_API_URL GITHUB_SERVER_URL GITHUB_GRAPHQL_URL GH_HOST'),
  row('ACTIONS', 'actions.githubusercontent.com github.com api.github.com',
    'ACTIONS_ID_TOKEN_REQUEST_URL ACTIONS_RUNTIME_URL ACTIONS_RESULTS_URL ACTIONS_CACHE_URL GITHUB_API_URL GITHUB_SERVER_URL'),
  row('GITLAB CI CI_JOB GL', 'gitlab.com', 'CI_API_V4_URL CI_SERVER_URL CI_SERVER_HOST CI_SERVER_FQDN CI_API_GRAPHQL_URL CI_REGISTRY'),
  row('BITBUCKET BB BIT_BUCKET', 'bitbucket.org api.bitbucket.org'),
  row('CODEBERG', 'codeberg.org'),
  row('AZURE_DEVOPS ADO AZDO SYSTEM_ACCESSTOKEN', 'dev.azure.com app.vssps.visualstudio.com',
    'SYSTEM_COLLECTIONURI SYSTEM_TEAMFOUNDATIONCOLLECTIONURI',
    '/*/_apis/public/distributedtask/webhooks /*/*/_apis/public/distributedtask/webhooks'),
  row('GITEA', 'gitea.com'),
  row('SOURCEGRAPH SRC_ACCESS_TOKEN', 'sourcegraph.com'),

  // CI and code quality
  row('CIRCLE CIRCLECI', 'circleci.com', '', 'internal.circleci.com'),
  row('TRAVIS', 'api.travis-ci.com'),
  row('BUILDKITE', 'api.buildkite.com graphql.buildkite.com agent.buildkite.com analytics-api.buildkite.com'),
  row('EXPO EAS', 'api.expo.dev exp.host'),
  row('CODECOV CODE_COV', 'codecov.io', 'CODECOV_URL'),
  row('COVERALLS', 'coveralls.io'),
  row('SONAR SONARCLOUD SONARQUBE', 'sonarcloud.io sonarqube.us sonarqube.au', 'SONAR_HOST_URL'),
  row('SNYK', 'api.snyk.io api.eu.snyk.io api.us.snyk.io api.au.snyk.io'),
  row('SEMGREP', 'semgrep.dev'),
  row('APPVEYOR', 'ci.appveyor.com', '', '/api/*/webhook'),
  row('CODEFRESH', 'g.codefresh.io'),
  row('BITRISE', 'api.bitrise.io'),
  row('CODEMAGIC', 'api.codemagic.io', '', '/hooks'),
  row('HARNESS', 'app.harness.io app3.harness.io accounts.harness.io accounts.eu.harness.io', '',
    '/gateway/pipeline/api/webhook /pipeline/api/webhook /gateway/ng/api/webhook'),
  row('SEMAPHORECI', 'semaphoreci.com'),
  row('DEPOT', 'api.depot.dev'),
  row('MERGIFY', 'api.mergify.com'),
  row('CODACY', 'api.codacy.com app.codacy.com'),
  row('DEEPSOURCE DEEP_SOURCE', 'api.deepsource.com'),
  row('GITGUARDIAN GIT_GUARDIAN', 'api.gitguardian.com api.eu1.gitguardian.com'),
  row('SOCKET', 'api.socket.dev'),
  row('CYPRESS', 'api.cypress.io'),
  row('PERCY', 'percy.io'),
  row('CHROMATIC', 'www.chromatic.com index.chromatic.com'),
  row('BROWSERSTACK BROWSER_STACK', 'api.browserstack.com api-cloud.browserstack.com hub-cloud.browserstack.com hub.browserstack.com'),
  row('SAUCE SAUCELABS', 'api.us-west-1.saucelabs.com api.eu-central-1.saucelabs.com ondemand.us-west-1.saucelabs.com '
    + 'ondemand.eu-central-1.saucelabs.com api.us-east-4.saucelabs.com ondemand.us-east-4.saucelabs.com'),
  row('LAMBDATEST LT', 'api.lambdatest.com hub.lambdatest.com mobile-api.lambdatest.com manual-api.lambdatest.com mobile-hub.lambdatest.com'),
  row('GHOSTINSPECTOR GHOST_INSPECTOR', 'api.ghostinspector.com'),
  row('K6', 'api.k6.io'),

  // Registries and artifact stores
  row('NPM NODE NPMJS YARN_NPM', 'registry.npmjs.org npmjs.com npmjs.org', 'NPM_CONFIG_REGISTRY NPM_REGISTRY_URL'),
  row('PYPI TWINE TEST_PYPI TESTPYPI POETRY_PYPI UV_PUBLISH', 'pypi.org upload.pypi.org test.pypi.org', 'TWINE_REPOSITORY_URL'),
  row('DOCKER DOCKERHUB', 'hub.docker.com docker.io registry-1.docker.io auth.docker.io'),
  row('RUBYGEMS GEM', 'rubygems.org'),
  row('CARGO CRATES', 'crates.io'),
  row('QUAY', 'quay.io'),
  row('NUGET', 'api.nuget.org www.nuget.org'),
  row('PACKAGIST', 'packagist.org packagist.com'),
  row('HEX_API_KEY', 'hex.pm'),
  row('SONATYPE OSSRH MAVEN_CENTRAL', 'central.sonatype.com ossrh-staging-api.central.sonatype.com'),
  row('ANACONDA CONDA', 'api.anaconda.org'),
  row('JFROG ARTIFACTORY JF', 'jfrog.io', 'JFROG_URL ARTIFACTORY_URL JF_URL'),
  row('CLOUDSMITH', 'api.cloudsmith.io upload.cloudsmith.io docker.cloudsmith.io dl.cloudsmith.io'),
  row('GEMFURY FURY', 'api.fury.io push.fury.io'),
  row('CLOJARS', 'clojars.org'),
  row('PACKAGECLOUD', 'packagecloud.io'),
  row('JSR', 'api.jsr.io jsr.io'),
  row('PUB PUB_DEV', 'pub.dev'),
  row('COCOAPODS', 'trunk.cocoapods.org'),
  row('HACKAGE', 'hackage.haskell.org'),
  row('CHOCOLATEY CHOCO', 'push.chocolatey.org community.chocolatey.org'),
  row('SNAPCRAFT', 'dashboard.snapcraft.io'),
  row('FLATHUB', 'hub.flathub.org'),
  row('VSCE', 'marketplace.visualstudio.com'),
  row('OVSX OPEN_VSX', 'open-vsx.org'),
  row('GRADLE_PUBLISH', 'plugins.gradle.org'),
  row('JITPACK', 'jitpack.io'),

  // Cloud, hosting, DNS and infrastructure
  row('AWS AMAZON', 'sts.amazonaws.com iam.amazonaws.com'),
  row('GOOGLE GCP GCLOUD GEMINI', 'googleapis.com', '',
    'storage.googleapis.com storage.mtls.googleapis.com *-storage.googleapis.com firebasestorage.googleapis.com commondatastorage.googleapis.com '
    + 'storage-upload.googleapis.com storage-download.googleapis.com rep.googleapis.com firestore.googleapis.com '
    + 'www.googleapis.com/storage www.googleapis.com/resumable/upload/storage www.googleapis.com/upload/storage www.googleapis.com/download/storage www.googleapis.com/batch/storage '
    + 'chat.googleapis.com cloudbuild.googleapis.com/v1/projects/*/triggers/*:webhook '
    + 'cloudbuild.googleapis.com/v1/projects/*/locations/*/triggers/*:webhook'),
  // A bucket can belong to anyone, so Cloud Storage does not count for an access token either.
  row('GOOGLE_ACCESS_TOKEN GOOGLE_OAUTH_ACCESS_TOKEN GOOGLE_CLOUD_ACCESS_TOKEN GCP_ACCESS_TOKEN GCLOUD_ACCESS_TOKEN CLOUDSDK_AUTH_ACCESS_TOKEN',
    'googleapis.com', '', 'storage.googleapis.com storage.mtls.googleapis.com *-storage.googleapis.com firebasestorage.googleapis.com commondatastorage.googleapis.com '
    + 'storage-upload.googleapis.com storage-download.googleapis.com storage.*.rep.googleapis.com '
    + 'www.googleapis.com/storage www.googleapis.com/resumable/upload/storage www.googleapis.com/upload/storage '
    + 'www.googleapis.com/download/storage www.googleapis.com/batch/storage chat.googleapis.com cloudbuild.googleapis.com/v1/projects/*/triggers/*:webhook '
    + 'cloudbuild.googleapis.com/v1/projects/*/locations/*/triggers/*:webhook'),
  row('FIREBASE', 'firebase.googleapis.com fcm.googleapis.com identitytoolkit.googleapis.com securetoken.googleapis.com'),
  row('AZURE_OPENAI', 'openai.azure.com'),
  row('AZURE ARM', 'management.azure.com login.microsoftonline.com graph.microsoft.com'),
  row('CLOUDFLARE CF CLOUD_FLARE', 'api.cloudflare.com dash.cloudflare.com', '', '/client/v4/pages/webhooks'),
  row('DIGITALOCEAN DO DIGITAL_OCEAN', 'api.digitalocean.com'),
  row('VERCEL', 'api.vercel.com vercel.com', '', '/v1/integrations/deploy'),
  row('NETLIFY', 'api.netlify.com', '', '/build_hooks'),
  row('HEROKU', 'api.heroku.com'),
  row('HETZNER HCLOUD', 'api.hetzner.cloud api.hetzner.com robot-ws.your-server.de'),
  row('LINODE', 'api.linode.com'),
  row('VULTR', 'api.vultr.com'),
  row('SCALEWAY SCW', 'api.scaleway.com api.scaleway.ai'),
  row('OVH', 'api.ovh.com eu.api.ovh.com ca.api.ovh.com api.us.ovhcloud.com api.eu.ovhcloud.com'),
  row('FLY', 'api.fly.io api.machines.dev registry.fly.io'),
  row('RENDER', 'api.render.com', '', '/deploy'),
  row('RAILWAY', 'backboard.railway.com backboard.railway.app'),
  row('KOYEB', 'app.koyeb.com'),
  row('DENO', 'api.deno.com'),
  row('NGROK', 'api.ngrok.com'),
  row('TAILSCALE TS', 'api.tailscale.com'),
  row('NS1', 'api.nsone.net'),
  row('FASTLY', 'api.fastly.com'),
  row('BUNNY BUNNYNET', 'api.bunny.net storage.bunnycdn.com video.bunnycdn.com'),
  row('CLOUDINARY', 'api.cloudinary.com api-eu.cloudinary.com api-ap.cloudinary.com'),
  row('PULUMI', 'api.pulumi.com'),
  row('TERRAFORM TFE TFC TF_API TF_TOKEN_APP_TERRAFORM_IO', 'app.terraform.io app.eu.terraform.io'),
  row('DOPPLER', 'api.doppler.com'),
  row('NORTHFLANK', 'api.northflank.com'),
  row('GANDI', 'api.gandi.net'),
  row('GODADDY GO_DADDY', 'api.godaddy.com api.ote-godaddy.com'),
  row('NAMECHEAP', 'api.namecheap.com api.sandbox.namecheap.com'),
  row('PORKBUN', 'api.porkbun.com'),
  row('DNSIMPLE', 'api.dnsimple.com api.sandbox.dnsimple.com'),
  row('INFISICAL', 'app.infisical.com us.infisical.com eu.infisical.com'),
  row('UPCLOUD', 'api.upcloud.com'),
  row('CIVO', 'api.civo.com'),
  row('CONTABO', 'api.contabo.com auth.contabo.com'),
  row('IONOS', 'api.ionos.com api.hosting.ionos.com'),
  row('GCORE', 'api.gcore.com'),
  row('AKAMAI', 'luna.akamaiapis.net'),
  row('IMPERVA', 'my.imperva.com api.imperva.com'),
  row('ZEROTIER ZERO_TIER ZT', 'api.zerotier.com my.zerotier.com'),
  row('NETBIRD NB', 'api.netbird.io'),
  row('HCP HASHICORP', 'api.cloud.hashicorp.com auth.idp.hashicorp.com'),
  row('SPACELIFT', 'app.spacelift.io app.us.spacelift.io'),
  row('ENV0', 'api.env0.com'),

  // File storage, backup and media files
  row('BACKBLAZE B2', 'api.backblazeb2.com'),
  row('WASABI', 'iam.wasabisys.com'),
  row('BOX', 'api.box.com upload.box.com account.box.com'),
  row('PCLOUD', 'api.pcloud.com eapi.pcloud.com', '', '/uploadtolink /uploadtransfer'),
  row('BORGBASE', 'api.borgbase.com'),
  row('UPLOADCARE', 'api.uploadcare.com upload.uploadcare.com'),
  row('UPLOADTHING', 'api.uploadthing.com'),
  row('IMAGEKIT', 'api.imagekit.io upload.imagekit.io'),
  row('IMGIX', 'api.imgix.com'),
  row('TINIFY TINYPNG TINYJPG', 'api.tinify.com'),
  row('CLOUDCONVERT CLOUD_CONVERT', 'api.cloudconvert.com'),
  row('REMOVEBG REMOVE_BG', 'api.remove.bg'),

  // Databases and content stores
  row('SUPABASE', 'api.supabase.com', 'SUPABASE_URL'),
  row('NEON', 'console.neon.tech'),
  row('PLANETSCALE PLANET_SCALE', 'api.planetscale.com'),
  row('TURSO', 'api.turso.tech', 'TURSO_DATABASE_URL'),
  row('UPSTASH', 'api.upstash.com'),
  row('MONGODB_ATLAS', 'cloud.mongodb.com'),
  row('COCKROACH COCKROACHDB', 'cockroachlabs.cloud'),
  row('SNOWFLAKE', 'snowflakecomputing.com'),
  row('DATABRICKS', 'accounts.cloud.databricks.com accounts.azuredatabricks.net accounts.gcp.databricks.com'),
  row('CONFLUENT', 'api.confluent.cloud api.telemetry.confluent.cloud'),
  row('INFLUX INFLUXDB', 'cloud2.influxdata.com'),
  row('CLICKHOUSE', 'api.clickhouse.cloud'),
  row('PINECONE', 'pinecone.io'),
  row('AIRTABLE AIR_TABLE', 'api.airtable.com content.airtable.com'),
  row('SANITY', 'api.sanity.io apicdn.sanity.io'),
  row('CONTENTFUL', 'api.contentful.com cdn.contentful.com preview.contentful.com upload.contentful.com '
    + 'graphql.contentful.com eu.contentful.com'),
  row('AIVEN', 'api.aiven.io'),
  row('XATA', 'api.xata.tech'),
  row('SINGLESTORE', 'api.singlestore.com'),
  row('COUCHBASE', 'cloudapi.cloud.couchbase.com'),
  row('YUGABYTE', 'cloud.yugabyte.com'),
  row('TIDB TIDBCLOUD', 'api.tidbcloud.com dedicated.tidbapi.com'),
  row('REDIS_CLOUD REDISCLOUD REDISLABS', 'api.redislabs.com'),
  row('MOTHERDUCK', 'api.motherduck.com'),
  row('FIREBOLT', 'api.app.firebolt.io id.app.firebolt.io'),
  row('FIVETRAN', 'api.fivetran.com'),
  row('AIRBYTE', 'api.airbyte.com'),
  row('DBT_CLOUD', 'cloud.getdbt.com us1.dbt.com us2.dbt.com us3.dbt.com us5.dbt.com eu1.dbt.com eu2.dbt.com eu3.dbt.com eu4.dbt.com '
    + 'au1.dbt.com au2.dbt.com jp1.dbt.com emea.dbt.com au.dbt.com'),
  row('HIGHTOUCH', 'api.hightouch.com'),
  row('TINYBIRD TB', 'api.tinybird.co api.us-east.tinybird.co api.europe-west2.gcp.tinybird.co '
    + 'api.northamerica-northeast2.gcp.tinybird.co api.eu-central-1.aws.tinybird.co api.eu-west-1.aws.tinybird.co '
    + 'api.us-east.aws.tinybird.co api.us-west-2.aws.tinybird.co api.ap-east-1.aws.tinybird.co '
    + 'api.ap-southeast-2.aws.tinybird.co'),
  row('TABLEAU', 'online.tableau.com'),
  row('LOOKER', 'cloud.looker.com'),

  // Vector databases and hosted search
  row('QDRANT', 'api.cloud.qdrant.io cloud.qdrant.io'),
  row('WEAVIATE WCD WCS', 'weaviate.cloud'),
  row('ZILLIZ', 'api.cloud.zilliz.com zillizcloud.com'),
  row('CHROMA', 'api.trychroma.com europe-west1.gcp.trychroma.com'),
  row('TURBOPUFFER', 'turbopuffer.com'),
  row('MEILISEARCH MEILI', 'meilisearch.io'),
  row('TYPESENSE', 'typesense.net'),
  row('ZEP', 'api.getzep.com'),
  row('MEM0', 'api.mem0.ai'),

  // Content management
  row('STORYBLOK', 'api.storyblok.com mapi.storyblok.com api-us.storyblok.com api-ca.storyblok.com api-ap.storyblok.com'),
  row('DATOCMS DATO', 'site-api.datocms.com graphql.datocms.com'),
  row('PRISMIC', 'prismic.io'),
  row('HYGRAPH GRAPHCMS', 'hygraph.com'),
  row('BUTTERCMS BUTTER_CMS BUTTER', 'api.buttercms.com'),
  row('CONTENTSTACK', 'api.contentstack.io cdn.contentstack.io eu-api.contentstack.com eu-cdn.contentstack.com au-api.contentstack.com '
    + 'azure-na-api.contentstack.com azure-eu-api.contentstack.com gcp-na-api.contentstack.com gcp-eu-api.contentstack.com'),
  row('KONTENT KONTENT_AI', 'manage.kontent.ai deliver.kontent.ai preview-deliver.kontent.ai'),
  row('BUILDER_IO', 'cdn.builder.io builder.io'),

  // Monitoring, analytics and incidents
  row('SENTRY', 'sentry.io', 'SENTRY_URL',
    'ingest.sentry.io ingest.us.sentry.io ingest.de.sentry.io /api/*/envelope /api/*/store /api/*/security '
    + '/api/*/cron /api/*/minidump /api/*/csp-report /api/embed /api/hooks'),
  row('DATADOG DD DATA_DOG', 'datadoghq.com datadoghq.eu ddog-gov.com', 'DD_SITE', 'event-management-intake. webhook-intake. /v1/input/+'),
  row('NEW_RELIC NEWRELIC NR', 'api.newrelic.com api.eu.newrelic.com log-api.newrelic.com log-api.eu.newrelic.com '
    + 'metric-api.newrelic.com metric-api.eu.newrelic.com trace-api.newrelic.com trace-api.eu.newrelic.com '
    + 'insights-collector.newrelic.com insights-collector.eu01.nr-data.net '
    + 'otlp.nr-data.net otlp.eu01.nr-data.net'),
  row('HONEYCOMB', 'api.honeycomb.io api.eu1.honeycomb.io'),
  row('GRAFANA GF', 'grafana.com grafana.net', 'GRAFANA_URL GF_SERVER_ROOT_URL',
    'grafana.net/integrations grafana.net/oncall/integrations grafana.net/collect'),
  row('BETTERSTACK BETTER_STACK BETTERUPTIME LOGTAIL', 'uptime.betterstack.com telemetry.betterstack.com', '',
    '/api/v1/incoming-webhook /api/v1/heartbeat'),
  row('PAPERTRAIL', 'papertrailapp.com/api/'),
  row('ROLLBAR', 'api.rollbar.com'),
  row('BUGSNAG', 'api.bugsnag.com notify.bugsnag.com build.bugsnag.com upload.bugsnag.com sessions.bugsnag.com'),
  row('AXIOM', 'api.axiom.co'),
  row('DYNATRACE DT_API_TOKEN', 'live.dynatrace.com sso.dynatrace.com api.dynatrace.com', '',
    'live.dynatrace.com/api/v2/logs/ingest live.dynatrace.com/api/v2/metrics/ingest '
    + 'live.dynatrace.com/api/v2/events/ingest live.dynatrace.com/bf'),
  row('ELASTIC', 'api.elastic-cloud.com', 'ELASTICSEARCH_URL ELASTICSEARCH_HOST ES_URL ES_HOST'),
  row('LAUNCHDARKLY LD LAUNCH_DARKLY', 'app.launchdarkly.com sdk.launchdarkly.com stream.launchdarkly.com app.eu.launchdarkly.com', '',
    '/webhook'),
  row('STATSIG', 'statsigapi.net api.statsig.com'),
  row('POSTHOG POST_HOG', 'app.posthog.com us.posthog.com eu.posthog.com us.i.posthog.com eu.i.posthog.com', '',
    'webhooks.us.posthog.com webhooks.eu.posthog.com'),
  row('MIXPANEL', 'mixpanel.com'),
  row('AMPLITUDE', 'amplitude.com'),
  row('SEGMENT', 'api.segment.io api.segmentapis.com events.eu1.segmentapis.com'),
  row('CHECKLY', 'api.checklyhq.com'),
  row('STATUSPAGE', 'api.statuspage.io'),
  row('PAGERDUTY PD PAGER_DUTY', 'api.pagerduty.com events.pagerduty.com api.eu.pagerduty.com events.eu.pagerduty.com', '',
    'events.pagerduty.com/integration events.eu.pagerduty.com/integration events.pagerduty.com/x-ere events.eu.pagerduty.com/x-ere'),
  row('OPSGENIE OPS_GENIE', 'api.opsgenie.com api.eu.opsgenie.com', '', '/v1/json'),
  row('VICTOROPS', 'api.victorops.com'),
  row('INCIDENT_IO INCIDENTIO', 'api.incident.io', '', '/v2/alert_events'),
  row('ROOTLY', 'api.rootly.com'),
  row('FIREHYDRANT', 'api.firehydrant.io'),
  row('ZENDUTY', 'www.zenduty.com', '', '/api/events /api/integration'),
  row('RAYGUN', 'api.raygun.com'),
  row('AIRBRAKE', 'api.airbrake.io', '', '/api/v3/projects'),
  row('HONEYBADGER', 'api.honeybadger.io app.honeybadger.io eu-api.honeybadger.io eu-app.honeybadger.io', '', '/v1/check_in'),
  row('APPSIGNAL', 'appsignal.com', '', 'push.appsignal.com'),
  row('CRONITOR', 'cronitor.io', '', '/p'),
  row('UPTIMEROBOT UPTIME_ROBOT', 'api.uptimerobot.com'),
  row('PINGDOM', 'api.pingdom.com'),
  row('STATUSCAKE STATUS_CAKE', 'api.statuscake.com'),
  row('HYPERPING', 'api.hyperping.io'),
  row('SPLUNK', 'splunkcloud.com signalfx.com', '', 'splunkcloud.com/services/collector'),
  row('SIGNOZ', 'signoz.cloud'),
  row('CORALOGIX', 'coralogix.com coralogix.us coralogix.in coralogixsg.com'),
  row('SUMOLOGIC SUMO_LOGIC SUMO', 'api.sumologic.com api.au.sumologic.com api.ca.sumologic.com api.ch.sumologic.com api.de.sumologic.com '
    + 'api.esc.sumologic.com api.eu.sumologic.com api.fed.sumologic.com api.jp.sumologic.com api.kr.sumologic.com '
    + 'api.us2.sumologic.com'),
  row('MEZMO LOGDNA', 'api.mezmo.com logs.mezmo.com'),
  row('LOGZ_IO LOGZIO', 'api.logz.io api-eu.logz.io api-au.logz.io api-ca.logz.io api-uk.logz.io'),
  row('LOGGLY', 'logs-01.loggly.com/inputs/ logs-01.loggly.com/bulk/ loggly.com/apiv2/', '', '/inputs/+ /bulk/+'),
  row('PLAUSIBLE', 'plausible.io', '', '/api/event'),
  row('FATHOM_ANALYTICS USEFATHOM', 'api.usefathom.com'),
  row('HEAP', 'heapanalytics.com c.eu.heap-api.com'),
  row('FULLSTORY FULL_STORY', 'api.fullstory.com'),
  row('HOTJAR', 'api.hotjar.io'),
  row('RUDDERSTACK RUDDER_STACK', 'api.rudderstack.com api.eu.rudderstack.com api.in.rudderstack.com'),
  row('PENDO', 'app.pendo.io app.eu.pendo.io app.jpn.pendo.io app.au.pendo.io'),
  row('MATOMO', 'matomo.cloud', '', '/matomo.php /piwik.php /js/tracker.php'),

  // Feature flags
  row('SPLIT_IO SPLITIO', 'api.split.io sdk.split.io events.split.io'),
  row('FLAGSMITH', 'api.flagsmith.com edge.api.flagsmith.com'),
  row('CONFIGCAT CONFIG_CAT', 'api.configcat.com cdn-global.configcat.com'),
  row('GROWTHBOOK GROWTH_BOOK', 'api.growthbook.io cdn.growthbook.io'),
  row('OPTIMIZELY', 'api.optimizely.com logx.optimizely.com cdn.optimizely.com'),
  row('DEVCYCLE DEV_CYCLE', 'api.devcycle.com bucketing-api.devcycle.com'),

  // Mobile and app stores
  row('APPLE ASC APP_STORE_CONNECT APPSTORE_CONNECT APP_STORE APPSTORE', 'api.appstoreconnect.apple.com appleid.apple.com api.storekit.apple.com api.storekit-sandbox.apple.com '
    + 'api.storekit.itunes.apple.com api.storekit-sandbox.itunes.apple.com'),
  row('APNS APN', 'api.push.apple.com api.sandbox.push.apple.com api.development.push.apple.com'),
  row('GOOGLE_PLAY PLAY_STORE', 'androidpublisher.googleapis.com oauth2.googleapis.com'),
  row('CHROME_WEB_STORE CWS', 'oauth2.googleapis.com chromewebstore.googleapis.com www.googleapis.com/chromewebstore/ '
    + 'www.googleapis.com/upload/chromewebstore/'),
  row('AMO WEB_EXT', 'addons.mozilla.org'),
  row('REVENUECAT REVENUE_CAT', 'api.revenuecat.com'),
  row('ADJUST', 'api.adjust.com automate.adjust.com'),
  row('APPSFLYER APPS_FLYER', 'hq1.appsflyer.com api3.appsflyer.com', '', '/inappevent'),
  row('BRANCH_IO', 'api2.branch.io'),

  // Chat, phone and push
  row('SLACK', 'slack.com', '', 'hooks.slack.com'),
  row('DISCORD', 'discord.com discordapp.com', '', '/api/webhooks /api/v/webhooks /api/v*/webhooks'),
  row('TELEGRAM TG', 'api.telegram.org', '', '/bot* /file/bot*'),
  row('MICROSOFT MSGRAPH MS_GRAPH ENTRA', 'graph.microsoft.com login.microsoftonline.com'),
  row('WEBEX', 'webexapis.com', '', '/v1/webhooks/incoming'),
  row('ZOOM', 'api.zoom.us zoom.us', '', 'integrations.zoom.us inbots.zoom.us'),
  row('TWILIO', 'api.twilio.com verify.twilio.com messaging.twilio.com lookups.twilio.com conversations.twilio.com content.twilio.com'),
  row('VONAGE NEXMO', 'api.nexmo.com rest.nexmo.com api-us.nexmo.com api-eu.nexmo.com api-ap.nexmo.com '
    + 'api-us.vonage.com api-eu.vonage.com api-ap.vonage.com video.api.vonage.com'),
  row('LINE', 'api.line.me api-data.line.me'),
  row('FACEBOOK FB META WHATSAPP INSTAGRAM', 'graph.facebook.com graph.instagram.com api.instagram.com'),
  row('INTERCOM', 'api.intercom.io api.eu.intercom.io api.au.intercom.io'),
  row('TELNYX', 'api.telnyx.com'),
  row('PLIVO', 'api.plivo.com'),
  row('MESSAGEBIRD MESSAGE_BIRD', 'rest.messagebird.com api.bird.com platform.bird.com'),
  row('AIRCALL', 'api.aircall.io'),
  row('DIALPAD', 'dialpad.com'),
  row('RINGCENTRAL RING_CENTRAL', 'platform.ringcentral.com'),
  row('PUSHOVER', 'api.pushover.net'),
  row('PUSHBULLET', 'api.pushbullet.com'),
  row('PUSHER', 'api.pusherapp.com pusher.com'),
  row('ABLY', 'rest.ably.io realtime.ably.net control.ably.net realtime.ably.io'),
  row('ONESIGNAL ONE_SIGNAL', 'onesignal.com'),
  row('COURIER', 'api.courier.com api.eu.courier.com'),
  row('NOVU', 'api.novu.co eu.api.novu.co'),
  row('KNOCK', 'api.knock.app'),

  // Mail
  row('SENDGRID SEND_GRID', 'api.sendgrid.com api.eu.sendgrid.com'),
  row('MAILGUN MAIL_GUN', 'api.mailgun.net api.eu.mailgun.net'),
  row('POSTMARK POSTMARKAPP', 'api.postmarkapp.com'),
  row('RESEND', 'api.resend.com'),
  row('MAILCHIMP MAIL_CHIMP', 'api.mailchimp.com mandrillapp.com'),
  row('MANDRILL', 'mandrillapp.com'),
  row('BREVO SENDINBLUE', 'api.brevo.com api.sendinblue.com'),
  row('KLAVIYO', 'a.klaviyo.com', '', '/client'),
  row('MAILJET', 'api.mailjet.com api.us.mailjet.com'),
  row('SPARKPOST SPARK_POST', 'api.sparkpost.com api.eu.sparkpost.com'),
  row('MAILERSEND MAILER_SEND', 'api.mailersend.com'),
  row('MAILERLITE MAILER_LITE', 'connect.mailerlite.com api.mailerlite.com'),
  row('CONVERTKIT KIT', 'api.convertkit.com api.kit.com', '', '/v3/forms/*/subscribe'),
  row('CUSTOMERIO CUSTOMER_IO',
    'api.customer.io track.customer.io api-eu.customer.io track-eu.customer.io cdp.customer.io cdp-eu.customer.io', '',
    '/v1/webhook /api/v1/forms'),
  row('LOOPS', 'app.loops.so', '', '/api/newsletter-form'),
  row('ITERABLE', 'api.iterable.com api.eu.iterable.com'),
  row('BRAZE', 'braze.com braze.eu', '', '/transformations'),

  // Payments and accounting
  row('STRIPE', 'api.stripe.com'),
  row('PAYPAL', 'api-m.paypal.com api-m.sandbox.paypal.com api.paypal.com api.sandbox.paypal.com'),
  row('SQUARE', 'connect.squareup.com connect.squareupsandbox.com'),
  row('PLAID', 'production.plaid.com sandbox.plaid.com'),
  row('PADDLE', 'api.paddle.com sandbox-api.paddle.com'),
  row('LEMONSQUEEZY LEMON_SQUEEZY', 'api.lemonsqueezy.com'),
  row('CHARGEBEE', 'chargebee.com'),
  row('COINBASE', 'api.coinbase.com api.cdp.coinbase.com api.exchange.coinbase.com api.developer.coinbase.com'),
  row('XERO', 'api.xero.com identity.xero.com'),
  row('RAZORPAY', 'api.razorpay.com'),
  row('MOLLIE', 'api.mollie.com'),
  row('GOCARDLESS GO_CARDLESS', 'api.gocardless.com api-sandbox.gocardless.com bankaccountdata.gocardless.com'),
  row('BRAINTREE', 'payments.braintree-api.com payments.sandbox.braintree-api.com api.braintreegateway.com api.sandbox.braintreegateway.com'),
  row('ADYEN', 'checkout-test.adyen.com management-test.adyen.com management-live.adyen.com adyenpayments.com pal-test.adyen.com '
    + 'kyc-test.adyen.com kyc-live.adyen.com'),
  row('RECURLY', 'v3.recurly.com v3.eu.recurly.com'),
  row('PAYSTACK', 'api.paystack.co'),
  row('FLUTTERWAVE', 'api.flutterwave.com idp.flutterwave.com f4bexperience.flutterwave.com developersandbox-api.flutterwave.com'),
  row('WISE TRANSFERWISE', 'api.wise.com api.wise-sandbox.com'),
  row('POLAR', 'api.polar.sh sandbox-api.polar.sh'),
  row('QUICKBOOKS QBO INTUIT', 'quickbooks.api.intuit.com sandbox-quickbooks.api.intuit.com oauth.platform.intuit.com'),
  row('FRESHBOOKS', 'api.freshbooks.com'),
  row('SAGE', 'api.accounting.sage.com oauth.accounting.sage.com'),
  row('BREX', 'platform.brexapis.com api.brex.com accounts-api.brex.com'),
  row('RAMP', 'api.ramp.com demo-api.ramp.com'),
  row('MERCURY', 'api.mercury.com api-sandbox.mercury.com oauth2.mercury.com'),
  row('EXPENSIFY', 'integrations.expensify.com'),
  row('GUMROAD', 'api.gumroad.com'),
  row('ALPACA APCA', 'api.alpaca.markets paper-api.alpaca.markets data.alpaca.markets broker-api.alpaca.markets '
    + 'broker-api.sandbox.alpaca.markets data.sandbox.alpaca.markets authx.alpaca.markets'),
  row('POLYGON_IO POLYGON_API_KEY MASSIVE', 'api.polygon.io api.massive.com'),
  row('FINNHUB', 'finnhub.io'),
  row('TIINGO', 'api.tiingo.com'),
  row('ALPHAVANTAGE ALPHA_VANTAGE', 'www.alphavantage.co'),
  row('OPENEXCHANGERATES OPEN_EXCHANGE_RATES', 'openexchangerates.org'),
  row('COINGECKO COIN_GECKO', 'api.coingecko.com pro-api.coingecko.com'),
  row('COINMARKETCAP CMC', 'pro-api.coinmarketcap.com'),
  row('ETHERSCAN', 'api.etherscan.io'),
  row('ALCHEMY', 'g.alchemy.com'),
  row('INFURA', 'infura.io'),
  row('KRAKEN', 'api.kraken.com'),
  row('BINANCE', 'api.binance.com api1.binance.com api2.binance.com api3.binance.com api4.binance.com api-gcp.binance.com '
    + 'fapi.binance.com dapi.binance.com testnet.binance.vision'),

  // Staff, time and documents
  row('BAMBOOHR BAMBOO_HR', 'api.bamboohr.com bamboohr.com', '', '/careers /jobs'),
  row('GUSTO', 'api.gusto.com api.gusto-demo.com'),
  row('RIPPLING', 'rest.ripplingapis.com api.rippling.com'),
  row('GREENHOUSE', 'harvest.greenhouse.io boards-api.greenhouse.io auth.greenhouse.io'),
  row('LEVER', 'api.lever.co auth.lever.co api.sandbox.lever.co', '', '/v0/postings'),
  row('WORKABLE', 'workable.com', '', 'apply.workable.com'),
  row('ASHBY ASHBYHQ', 'api.ashbyhq.com'),
  row('PERSONIO', 'api.personio.de'),
  row('DEEL', 'api.letsdeel.com api-sandbox.demo.deel.com'),
  row('HIBOB', 'api.hibob.com api.sandbox.hibob.com'),
  row('HARVEST', 'api.harvestapp.com id.getharvest.com'),
  row('TOGGL', 'api.track.toggl.com'),
  row('CLOCKIFY', 'api.clockify.me euc1.clockify.me use2.clockify.me euw2.clockify.me apse2.clockify.me'),
  row('DOCUSIGN', 'account.docusign.com account-d.docusign.com docusign.net api.docusign.com api-d.docusign.com'),
  row('DROPBOX_SIGN HELLOSIGN', 'api.hellosign.com'),
  row('PANDADOC PANDA_DOC', 'api.pandadoc.com'),

  // CRM, support, shops and forms
  row('HUBSPOT HUB_SPOT', 'api.hubapi.com'),
  row('SALESFORCE SFDC SALES_FORCE SF',
    'login.salesforce.com test.salesforce.com my.salesforce.com/services/data/ my.salesforce.com/services/oauth2/ '
    + 'my.salesforce.com/services/Soap/ my.salesforce.com/services/async/',
    'SALESFORCE_INSTANCE_URL SF_INSTANCE_URL SF_ORG_INSTANCE_URL SFDX_INSTANCE_URL', '/services/Soap/class /services/data/*/actions/custom'),
  row('PIPEDRIVE', 'pipedrive.com', '', 'webforms.pipedrive.com'),
  row('ZENDESK', 'zendesk.com', '', '/api/v2/requests /api/v2/requests.json /requests /hc'),
  row('FRESHDESK', 'freshdesk.com', '', '/support /widgets'),
  row('HELPSCOUT HELP_SCOUT', 'api.helpscout.net docsapi.helpscout.net'),
  row('SHOPIFY', 'myshopify.com/admin/ partners.shopify.com', 'SHOPIFY_STORE_URL SHOPIFY_STORE_DOMAIN SHOPIFY_SHOP_URL SHOPIFY_SHOP_DOMAIN'),
  row('TYPEFORM TYPE_FORM', 'api.typeform.com api.eu.typeform.com api.typeform.eu'),
  row('CALENDLY', 'api.calendly.com'),
  row('WEBFLOW WEB_FLOW', 'api.webflow.com'),
  row('FRESHSERVICE', 'freshservice.com', '', '/support'),
  row('FRONT FRONTAPP', 'api2.frontapp.com'),
  row('CRISP', 'api.crisp.chat'),
  row('GORGIAS', 'gorgias.com'),
  row('KUSTOMER', 'api.kustomerapp.com', '', '/v1/hooks'),
  row('LIVECHAT', 'api.livechatinc.com api.livechat.com accounts.livechat.com'),
  row('PYLON', 'api.usepylon.com'),
  row('CANNY', 'canny.io'),
  row('USERVOICE', 'uservoice.com', '', '/api/v1/tickets.json'),
  row('ATTIO', 'api.attio.com'),
  row('COPPER', 'api.copper.com'),
  row('CLOSE_API CLOSE_CRM', 'api.close.com'),
  row('APOLLO_IO APOLLOIO', 'api.apollo.io'),
  row('HUNTER', 'api.hunter.io'),
  row('ZOHO', 'www.zohoapis.com www.zohoapis.eu accounts.zoho.com accounts.zoho.eu www.zohoapis.in www.zohoapis.com.au '
    + 'www.zohoapis.jp www.zohoapis.ca www.zohoapis.sa accounts.zoho.in accounts.zoho.com.au accounts.zoho.jp '
    + 'accounts.zohocloud.ca accounts.zoho.sa', '', '/crm/*/functions /creator/custom'),
  row('BIGCOMMERCE BIG_COMMERCE', 'api.bigcommerce.com login.bigcommerce.com'),
  row('SURVEYMONKEY SURVEY_MONKEY', 'api.surveymonkey.com'),
  row('PRINTFUL', 'api.printful.com'),
  row('ETSY', 'api.etsy.com openapi.etsy.com'),
  row('EBAY', 'api.ebay.com api.sandbox.ebay.com'),
  row('SHIPPO', 'api.goshippo.com'),
  row('EASYPOST', 'api.easypost.com'),
  row('SHIPSTATION', 'ssapi.shipstation.com api.shipstation.com'),
  row('SHIPENGINE', 'api.shipengine.com'),
  row('AFTERSHIP', 'api.aftership.com'),
  row('EVENTBRITE', 'www.eventbriteapi.com'),

  // Project, design and file tools
  row('ATLASSIAN JIRA CONFLUENCE', 'atlassian.net api.atlassian.com api.bitbucket.org',
    'ATLASSIAN_URL ATLASSIAN_BASE_URL JIRA_URL JIRA_BASE_URL CONFLUENCE_URL CONFLUENCE_BASE_URL',
    'api.atlassian.com/jsm/ops/integration atlassian.net/servicedesk/customer atlassian.net/rest/collectors'),
  row('LINEAR', 'api.linear.app'),
  row('NOTION', 'api.notion.com'),
  row('ASANA', 'app.asana.com'),
  row('TRELLO', 'api.trello.com trello.com'),
  row('CLICKUP CLICK_UP', 'api.clickup.com'),
  row('MONDAY', 'api.monday.com'),
  row('SHORTCUT', 'api.app.shortcut.com'),
  row('TODOIST', 'api.todoist.com'),
  row('FIGMA', 'api.figma.com'),
  row('MIRO', 'api.miro.com'),
  row('DROPBOX', 'api.dropboxapi.com content.dropboxapi.com', '', 'content.dropboxapi.com/apitul'),
  row('POSTMAN', 'api.getpostman.com api.postman.com api.eu.postman.com'),
  row('ZAPIER', 'api.zapier.com'),
  row('BASECAMP', '3.basecampapi.com launchpad.37signals.com', '', '/*/integrations'),
  row('SMARTSHEET', 'api.smartsheet.com api.smartsheet.eu api.smartsheet.au api.smartsheetgov.com'),
  row('WRIKE', 'www.wrike.com app-eu.wrike.com login.wrike.com'),
  row('AHA', 'aha.io', '', '/api/v1/webhooks'),
  row('PRODUCTBOARD PRODUCT_BOARD', 'api.productboard.com'),
  row('TEAMWORK', 'teamwork.com'),
  row('RAINDROP', 'api.raindrop.io'),
  row('READWISE', 'readwise.io'),
  row('LUCID', 'api.lucid.co'),
  row('ZEPLIN', 'api.zeplin.dev'),
  row('CANVA', 'api.canva.com'),
  row('ADOBE', 'ims-na1.adobelogin.com firefly-api.adobe.io api.adobe.io'),
  row('UNSPLASH', 'api.unsplash.com'),
  row('PEXELS', 'api.pexels.com'),
  row('GIPHY', 'api.giphy.com'),
  row('LOKALISE', 'api.lokalise.com'),
  row('CROWDIN', 'api.crowdin.com'),
  row('PHRASE', 'api.phrase.com api.us.app.phrase.com'),

  // Video and audio
  row('MUX', 'api.mux.com'),
  row('VIMEO', 'api.vimeo.com'),
  row('WISTIA', 'api.wistia.com upload.wistia.com'),
  row('LIVEKIT LIVE_KIT', 'livekit.cloud'),
  row('DAILY_API DAILY_CO', 'api.daily.co'),
  row('AGORA', 'api.agora.io'),
  row('JWPLAYER JW_PLAYER', 'api.jwplayer.com'),
  row('HEYGEN HEY_GEN', 'api.heygen.com upload.heygen.com'),
  row('SYNTHESIA', 'api.synthesia.io'),
  row('TWITCH', 'api.twitch.tv id.twitch.tv'),
  row('YOUTUBE YT', 'youtube.googleapis.com oauth2.googleapis.com www.googleapis.com/youtube/ www.googleapis.com/upload/youtube/'),

  // AI
  row('OPENAI OPEN_AI', 'api.openai.com openai.com', 'OPENAI_BASE_URL OPENAI_API_BASE'),
  row('ANTHROPIC CLAUDE', 'api.anthropic.com anthropic.com', 'ANTHROPIC_BASE_URL'),
  row('HF HUGGINGFACE HUGGING', 'huggingface.co hf.co', 'HF_ENDPOINT HF_INFERENCE_ENDPOINT'),
  row('GROQ', 'api.groq.com'),
  row('MISTRAL MISTRALAI', 'api.mistral.ai'),
  row('COHERE CO_API', 'api.cohere.com api.cohere.ai'),
  row('REPLICATE', 'api.replicate.com'),
  row('TOGETHER TOGETHERAI', 'api.together.xyz api.together.ai'),
  row('FIREWORKS', 'api.fireworks.ai'),
  row('OPENROUTER OPEN_ROUTER', 'openrouter.ai'),
  row('PERPLEXITY PPLX', 'api.perplexity.ai'),
  row('DEEPSEEK DEEP_SEEK', 'api.deepseek.com'),
  row('XAI X_AI GROK', 'api.x.ai management-api.x.ai'),
  row('ELEVENLABS ELEVEN', 'api.elevenlabs.io api.us.elevenlabs.io api.eu.residency.elevenlabs.io '
    + 'api.in.residency.elevenlabs.io api.sg.residency.elevenlabs.io'),
  row('DEEPL', 'api.deepl.com api-free.deepl.com api-us.deepl.com api-jp.deepl.com'),
  row('LANGSMITH LANGCHAIN', 'api.smith.langchain.com eu.api.smith.langchain.com', '', '/api/v1/feedback/tokens/* /feedback/tokens/*'),
  row('WANDB', 'api.wandb.ai trace.wandb.ai api.inference.wandb.ai'),
  row('DEEPGRAM DEEP_GRAM', 'api.deepgram.com api.us.deepgram.com api.eu.deepgram.com api.au.deepgram.com api.in.deepgram.com agent.deepgram.com'),
  row('ASSEMBLYAI ASSEMBLY_AI', 'api.assemblyai.com api.eu.assemblyai.com streaming.assemblyai.com streaming.us.assemblyai.com '
    + 'streaming.eu.assemblyai.com llmgw.us.assemblyai.com llmgw.eu.assemblyai.com tts.us.assemblyai.com '
    + 'tts.eu.assemblyai.com'),
  row('CARTESIA', 'api.cartesia.ai'),
  row('VOYAGE VOYAGEAI', 'api.voyageai.com ai.mongodb.com'),
  row('JINA JINAAI', 'api.jina.ai s.jina.ai'),
  row('STABILITY STABILITYAI', 'api.stability.ai'),
  row('NVIDIA NGC', 'integrate.api.nvidia.com ai.api.nvidia.com api.ngc.nvidia.com nvcr.io'),
  row('CEREBRAS', 'api.cerebras.ai'),
  row('SAMBANOVA', 'api.sambanova.ai'),
  row('MOONSHOT KIMI', 'api.moonshot.ai api.moonshot.cn'),
  row('DASHSCOPE', 'dashscope.aliyuncs.com dashscope-intl.aliyuncs.com dashscope-us.aliyuncs.com'),
  row('ZHIPU ZHIPUAI ZAI Z_AI', 'open.bigmodel.cn api.z.ai'),
  row('MINIMAX', 'api.minimax.io api.minimaxi.com api.minimax.cn api-us.minimax.io'),
  row('HYPERBOLIC', 'api.hyperbolic.ai'),
  row('NOVITA', 'api.novita.ai'),
  row('DEEPINFRA DEEP_INFRA', 'api.deepinfra.com'),
  row('RUNPOD', 'api.runpod.io rest.runpod.io'),
  row('LAMBDA_LABS LAMBDALABS', 'cloud.lambda.ai cloud.lambdalabs.com cloud.lambda.com'),
  row('AI21', 'api.ai21.com'),
  row('LANGFUSE', 'cloud.langfuse.com us.cloud.langfuse.com'),
  row('BRAINTRUST', 'api.braintrust.dev api-eu.braintrust.dev gateway.braintrust.dev'),
  row('HELICONE', 'api.helicone.ai ai-gateway.helicone.ai oai.helicone.ai'),
  row('AI_GATEWAY_API_KEY', 'ai-gateway.vercel.sh'),
  row('LLAMA_CLOUD LLAMACLOUD LLAMAINDEX', 'api.cloud.llamaindex.ai/api/ api.cloud.eu.llamaindex.ai/api/'),
  row('UNSTRUCTURED', 'api.unstructuredapp.io platform.unstructuredapp.io'),
  row('COMET', 'www.comet.com'),
  row('KAGGLE', 'www.kaggle.com api.kaggle.com'),
  row('ROBOFLOW', 'api.roboflow.com'),
  row('LEONARDO', 'cloud.leonardo.ai'),
  row('IDEOGRAM', 'api.ideogram.ai'),
  row('LUMA LUMAAI', 'api.lumalabs.ai'),
  row('RECRAFT', 'external.api.recraft.ai'),
  row('RUNWAYML RUNWAY', 'api.dev.runwayml.com'),
  row('CURSOR_API', 'api.cursor.com'),

  // Maps, search and lookups
  row('MAPBOX', 'api.mapbox.com'),
  row('OPENWEATHER OPENWEATHERMAP OPEN_WEATHER OWM', 'api.openweathermap.org pro.openweathermap.org'),
  row('ALGOLIA', 'algolia.net algolianet.com insights.algolia.io insights.us.algolia.io insights.de.algolia.io'),
  row('BRAVE', 'api.search.brave.com'),
  row('FIRECRAWL', 'api.firecrawl.dev'),
  row('VIRUSTOTAL VT VIRUS_TOTAL', 'www.virustotal.com'),
  row('MAPTILER MAP_TILER', 'api.maptiler.com'),
  row('HERE', 'hereapi.com account.api.here.com'),
  row('TOMTOM TOM_TOM', 'api.tomtom.com'),
  row('GMAPS GOOGLE_MAPS', 'maps.googleapis.com places.googleapis.com routes.googleapis.com'),
  row('ARCGIS ESRI', 'www.arcgis.com geocode-api.arcgis.com route-api.arcgis.com logistics.arcgis.com'),
  row('OPENCAGE', 'api.opencagedata.com'),
  row('GEOAPIFY', 'api.geoapify.com'),
  row('OPENROUTESERVICE ORS', 'api.heigit.org'),
  row('STADIA STADIAMAPS STADIA_MAPS', 'api.stadiamaps.com tiles.stadiamaps.com api-eu.stadiamaps.com tiles-eu.stadiamaps.com'),
  row('RADAR', 'api.radar.io'),
  row('GEOCODIO', 'api.geocod.io'),
  row('IPINFO', 'ipinfo.io api.ipinfo.io'),
  row('IPSTACK', 'api.ipstack.com'),
  row('IPDATA', 'api.ipdata.co eu-api.ipdata.co'),
  row('MAXMIND MAX_MIND', 'geoip.maxmind.com download.maxmind.com updates.maxmind.com geolite.info minfraud.maxmind.com'),
  row('WHAT3WORDS', 'api.what3words.com'),
  row('WEATHERAPI WEATHER_API', 'api.weatherapi.com'),
  row('SERPAPI SERP_API', 'serpapi.com'),
  row('SERPER', 'google.serper.dev'),
  row('TAVILY', 'api.tavily.com'),
  row('EXA', 'api.exa.ai'),
  row('NEWSAPI NEWS_API', 'newsapi.org'),
  row('TMDB', 'api.themoviedb.org'),
  row('SHODAN', 'api.shodan.io'),
  row('CENSYS', 'api.platform.censys.io'),
  row('ABUSEIPDB ABUSE_IPDB', 'api.abuseipdb.com'),
  row('HIBP HAVEIBEENPWNED', 'haveibeenpwned.com'),
  row('URLSCAN', 'urlscan.io'),
  row('GREYNOISE', 'api.greynoise.io'),
  row('SECURITYTRAILS', 'api.securitytrails.com'),
  row('HACKERONE', 'api.hackerone.com'),

  // Identity and social
  row('OKTA', 'okta.com oktapreview.com okta-emea.com', 'OKTA_DOMAIN OKTA_ORG_URL',
    'workflows.okta.com workflows.oktapreview.com workflows.okta-emea.com'),
  row('AUTH0', 'auth0.com', 'AUTH0_DOMAIN AUTH0_ISSUER_BASE_URL', '/dbconnections /oidc/register /passwordless/start'),
  row('CLERK', 'api.clerk.com'),
  row('WORKOS', 'api.workos.com'),
  row('TWITTER', 'api.twitter.com api.x.com'),
  row('LINKEDIN', 'api.linkedin.com www.linkedin.com'),
  row('SPOTIFY', 'api.spotify.com accounts.spotify.com'),
  row('STYTCH', 'api.stytch.com test.stytch.com'),
  row('ONELOGIN ONE_LOGIN', 'onelogin.com'),
  row('DUO', 'duosecurity.com'),
  row('DESCOPE', 'api.descope.com api.euc1.descope.com api.aps2.descope.com api.cac1.descope.com api.euw2.descope.com '
    + 'api.aps1.descope.com api.sae1.descope.com'),
  row('KINDE', 'kinde.com/api/ kinde.com/oauth2/'),
  row('JUMPCLOUD JUMP_CLOUD', 'console.jumpcloud.com console.eu.jumpcloud.com console.in.jumpcloud.com'),
  row('BITWARDEN BWS BW_SESSION BW_CLIENTID BW_CLIENTSECRET BW_PASSWORD', 'api.bitwarden.com identity.bitwarden.com api.bitwarden.eu identity.bitwarden.eu'),
  row('REDDIT', 'oauth.reddit.com www.reddit.com'),
  row('PINTEREST', 'api.pinterest.com'),
  row('TIKTOK TIK_TOK', 'open.tiktokapis.com business-api.tiktok.com open-upload.tiktokapis.com'),
  row('STRAVA', 'www.strava.com'),
  row('PATREON', 'www.patreon.com'),
  row('YELP', 'api.yelp.com'),
];

/** Every listed name with its service. */
const SERVICE_BY_NAME: ReadonlyMap<string, CredentialService> = new Map(
  CREDENTIAL_SERVICES.flatMap(s => s.names.map(n => [n, s] as const)));
/** First parts of the listed names. */
const LISTED_FIRST_PARTS: ReadonlySet<string> = new Set([...SERVICE_BY_NAME.keys()].map(n => n.split('_', 1)[0]!));
const LONGEST_NAME = Math.max(...[...SERVICE_BY_NAME.keys()].map(n => n.split('_').length));

/** The longest listed name that a name (as parts) starts with: its service and its number of parts. */
export function listedNameOf(parts: readonly string[]): { service: CredentialService; length: number } | undefined {
  for (let length = Math.min(parts.length, LONGEST_NAME); length > 0; length--) {
    const service = SERVICE_BY_NAME.get(parts.slice(0, length).join('_'));
    if (service) return { service, length };
  }
  return undefined;
}

/** The listed service a credential name (as parts) belongs to. */
export const serviceOf = (parts: readonly string[]): CredentialService | undefined => listedNameOf(parts)?.service;

/** A name of dot-separated labels, without a final dot. */
const HOST_NAME_RE = /^[a-z0-9_-]+(?:\.[a-z0-9_-]+)*$/;

/** Text in a path that a client or server can read as another path. */
const UNSURE_PATH_RE = /\.\.|%2e|%2f|%5c|[\\{}[\]]/i;
/** An unknown part that can complete a percent code, or a segment that is only dots without it. */
export const UNSURE_PART_RE = /%[^/]?\0|(?:^|\/)\0*\.(?:\0|\.)*(?=\/|$)/;

/** Text in a path that a client replaces, so that the path cannot be compared. */
const UNREADABLE_PATH_RE = /\.\.|[\\{}[\]]/;

/** Stands in a path for a variable that holds a credential of the service. */
export const OWN_KEY_PART = '\x02';
const VARIABLE_SEGMENT_RE = /^[\0\x02]+$/;
/** A segment that leads out of the path before it. */
const UP_SEGMENT_RE = /(?:^|\/)\.\.(?:\/|$)/;

/** The ways to read a path: as written, and in its shortest form with percent codes read, a coded slash kept or not. */
function spellingsOf(path: string): string[] {
  const read = (coded: RegExp): string => path.replace(coded, code => String.fromCharCode(parseInt(code.slice(1), 16)))
    .replace(/;[^/]*/g, '').replace(/\/(?:\.?\/)+/g, '/').toLowerCase();
  return [path.toLowerCase(), read(/%(?!2f)[2-7][0-9a-f]/gi), read(/%[2-7][0-9a-f]/gi)];
}

function isSegment(segment: string, wanted: string): boolean {
  if (segment === '') return false;
  if (wanted === '*') return true;
  if (wanted === '+') return segment !== OWN_KEY_PART;
  if (wanted.startsWith('*')) return segment.endsWith(wanted.slice(1));
  if (wanted.endsWith('*')) return segment.startsWith(wanted.slice(0, -1)) && segment.length >= wanted.length;
  return segment === wanted;
}

interface Segment { text: string; canBeEmpty: boolean }

/** True when the segments of a path start with `wanted`. A segment that is empty, or can be, may be left out,
 *  but not one that holds the service's own key where `+` is wanted. */
function startsWithSegments(segments: readonly Segment[], wanted: readonly string[], work?: { steps: number }): boolean {
  /** Bit n: the path so far can stand for the first n wanted segments. */
  let matched = 1;
  for (const { text, canBeEmpty } of segments) {
    if (work) work.steps++;
    let next = 0;
    for (let n = 0; n < wanted.length; n++) {
      if ((matched & (1 << n)) === 0) continue;
      if (isSegment(text, wanted[n]!)) {
        if (n + 1 === wanted.length) return true;
        next |= 1 << (n + 1);
      }
      if (canBeEmpty && !(wanted[n] === '+' && text === OWN_KEY_PART)) next |= 1 << n;
    }
    if (next === 0) return false;
    matched = next;
  }
  return false;
}

/** `path` without the variables that stand beside other text in a segment. */
const withoutParts = (path: string): string =>
  path.split('/').map(s => (VARIABLE_SEGMENT_RE.test(s) ? s : s.replace(/[\0\x02]/g, ''))).join('/');

/** True when `host` is `name` or under it. `*` stands for one label, `*x` for one that ends in `x`. */
function isUnder(host: string, name: string): boolean {
  if (!name.includes('*')) return host === name || host.endsWith(`.${name}`);
  const wanted = name.split('.');
  const labels = host.split('.').slice(-wanted.length);
  return labels.length === wanted.length && wanted.every((w, i) => (w.startsWith('*') ? labels[i]!.endsWith(w.slice(1)) : w === labels[i]));
}

/** A path as the left-out paths are compared with it. `segments` is null when it cannot be read. */
export interface ReadPath { segments: readonly (readonly Segment[])[] | null }

/** Reads a path; the caller keeps the answer for each path text. An unknown part of it can be empty. */
export function readPath(path: string): ReadPath {
  const known = withoutParts(path);
  const spellings = spellingsOf(known);
  if (UNREADABLE_PATH_RE.test(path) || spellingsOf(path).some(s => s.includes('..')) || spellings.some(s => UP_SEGMENT_RE.test(s))) return { segments: null };
  return { segments: [...new Set(spellings)].map(s => s.split('/').slice(1)
    .map(text => ({ text, canBeEmpty: text === '' || VARIABLE_SEGMENT_RE.test(text) }))) };
}

/** The segments of each left-out path, split once. */
const LEFT_OUT_PATHS: ReadonlyMap<string, readonly string[]> = new Map(CREDENTIAL_SERVICES.flatMap(s => s.except)
  .filter(e => e.includes('/')).map(e => [e, e.slice(e.indexOf('/') + 1).toLowerCase().split('/')]));

/** Whether the command sets a variable of a path: not, to a plain word, or to something that can change the path before it. */
export type PathSet = 'no' | 'plain' | 'any';

/**
 * True when the service leaves an address out. `host` is null when a variable
 * holds it; `labels` are the first labels as written.
 */
export function isLeftOut(service: CredentialService, labels: string, host: string | null, path: ReadPath, pathSet: PathSet, work?: { steps: number }): boolean {
  return service.except.some((entry) => {
    const slash = entry.indexOf('/');
    if (slash < 0) return entry.endsWith('.') ? labels.startsWith(entry) : host !== null && isUnder(host, entry);
    if (slash > 0 && host !== null && !isUnder(host, entry.slice(0, slash))) return false;
    if (pathSet !== 'no' || path.segments === null) return true;
    return path.segments.some(s => startsWithSegments(s, LEFT_OUT_PATHS.get(entry)!, work));
  });
}

/**
 * True when a host (lower case) is one of the service's hosts or a subdomain of
 * one and the path has the start that the host requires. `isLeftOut` is a separate question.
 */
export function isServiceAddress(service: CredentialService, host: string, path: string, pathSet: PathSet): boolean {
  const under = (h: string): boolean => isUnder(host, h);
  if (!HOST_NAME_RE.test(host)) return false;
  return service.hosts.some((entry) => {
    const slash = entry.indexOf('/');
    if (slash < 0) return under(entry);
    return under(entry.slice(0, slash)) && path.startsWith(entry.slice(slash)) && pathSet !== 'any'
      && !UNSURE_PATH_RE.test(path) && !UNSURE_PART_RE.test(path);
  });
}

// ---------------------------------------------------------------------------
// A service that is not listed.
// ---------------------------------------------------------------------------

const MIN_NAME = 4;

const words = (text: string): string[] => text.trim().split(/\s+/);

/**
 * First name parts that do not name a service. Three groups: words for a role,
 * an environment or a purpose; software that many parties run themselves; and
 * services whose customers use its name for addresses of their own.
 */
const NO_SERVICE_NAME: ReadonlySet<string> = new Set([
  ...words(`
    ACCESS ACCOUNT ACCOUNTS ADMIN AGENT ALERT ALERTS ANALYTICS API APIS APPLICATION APPS ARTIFACT ARTIFACTS ASSETS
    AUTH AUTHENTICATION AUTHORIZATION BACKEND BACKUP BACKUPS BASE BASIC BEARER BETA BILLING BUILD BUILDER BUILDS
    CACHE CALLBACK CERT CERTIFICATE CHAT CLIENT CLOUD CLUSTER CODE COLLECTOR COMPANY CONFIG CONSOLE CONSUMER CONTENT
    CONTROL COOKIE COOKIES CORE CREDENTIAL CREDENTIALS CREDS CRON CUSTOM CUSTOMER CUSTOMERS DASHBOARD DATA DATABASE
    DEBUG DEFAULT DEMO DEPLOY DEPLOYER DEPLOYMENT DEVELOP DEVELOPER DEVELOPMENT DEVICE DEVOPS DOCS DOMAIN DOWNLOAD
    EDGE EMAIL ENCRYPTION ENDPOINT ENGINE EVENT EVENTS EXAMPLE EXPORT EXTERNAL FEED FILE FILES FORM FORMS FRONTEND
    GATEWAY GLOBAL GROUP GUEST HEALTH HOME HOOK HOOKS HOST HOSTING HTTP HTTPS IDENTITY IMAGE IMAGES IMPORT INBOX
    INFRA INGEST INTEGRATION INTERNAL INVENTORY INVOICE ISSUER JOBS JSON LICENSE LIVE LOCAL LOGGER LOGGING LOGIN LOGS
    MACHINE MAIL MAILER MAIN MANAGEMENT MANAGER MASTER MEDIA MEMBER MESSAGE MESSAGES METRICS MOBILE MODEL MONITOR
    MONITORING NETWORK NODES NOTIFICATION NOTIFICATIONS NOTIFY OAUTH OFFICE ONLINE ORDER ORDERS PACKAGE PACKAGES
    PARTNER PASS PASSPHRASE PASSWORD PASSWD PAYMENT PAYMENTS PERSONAL PIPELINE PLATFORM PLUGIN PORTAL PREPROD PREVIEW
    PRIVATE PROD PRODUCT PRODUCTION PRODUCTS PROFILE PROJECT PROXY PUBLIC PUBLISH PUSH QUEUE READ READER READONLY
    REDIRECT REFRESH REGISTRY RELAY RELEASE REMOTE REPO REPORT REPORTS REPOSITORY REQUEST RESOURCE ROBOT ROOT RUNNER
    SANDBOX SCRAPER SCRIPT SEARCH SECRET SECRETS SECURE SECURITY SERVER SERVERS SERVICE SERVICES SESSION SETUP SHARED
    SHOP SIGNATURE SIGNING SITE SMTP SOURCE SSH STAGE STAGING STATIC STATUS STORAGE STORE STREAM SUPER SUPPORT SYNC
    SYSTEM TARGET TEAM TEMP TEMPORARY TENANT TEST TESTING TICKET TICKETS TOKEN TOKENS TOOL TOOLS TRACKING UPDATE
    UPDATES UPLOAD UPLOADS UPSTREAM USER USERS VAULT VENDOR VERIFY VIEWER WEBAPP WEBHOOK WEBHOOKS WEBSITE WIKI WORK
    WORKER WORKERS WORKFLOW WORKSPACE WRITE WRITER
    AREA ASSET AUDIT BATCH BOARD BOOK BULK CALL CASE CHECK COLLECT COMMAND CONNECT COPY COUNT CURRENT DAILY DIRECT DISPATCH
    DRAFT DROP DUMP ECHO ENTRY ERROR EXIT EXTRA FETCH FIELD FINAL FIRST FLOW FORWARD FULL GENERAL HEAD HELP HOURLY INFO
    INPUT ITEM KEEP LAST LEAD LINK LIST LISTEN LOAD LOCK MENU MIRROR NAME NOTE OPEN OTHER OUTPUT PAGE PING PLAN PLAY POLL
    POOL PORT POST PRINT PROBE PULL QUERY QUICK REAL RECEIVE RECORD REPLY RESULT RETURN ROUTE ROUTER RULE SAFE SAVE SCAN
    SEND SENDER SHARE SHORT SIDE SIGN SIMPLE SINGLE SMART SPACE SPEED START STATE STEP STOP STUB SUBMIT SUPPLY SWITCH TABLE
    TASK TEXT TIME TRACE TRACK TRACKER TRADE TRANSFER TRIGGER TRUST UNIT VALUE VIEW VISIT WATCH WEEKLY WORD WORLD ZONE
    ATLAS BANK DEST DESTINATION RECEIVER SINK BLOG BOOKING BUSINESS CALENDAR CAMPAIGN CARD CART CATALOG CHECKOUT CONTACT CRYPTO DELIVERY EMPLOYEE
    FINANCE FORUM GAME LEDGER LEGAL MARKET MARKETING NEWS NEWSLETTER PARENT PAYROLL PHONE PRICING PRIMARY RESEARCH
    SALES SCHOOL SECONDARY SHIPPING SOCIAL STOCK STUDENT SUBSCRIPTION SURVEY TRADING TRAVEL VIDEO VOICE WALLET WEATHER`),
  ...words(`
    AIRFLOW ARGOCD CASSANDRA CONSUL COUCHDB ELASTICSEARCH ETCD GRAYLOG HARBOR JENKINS KAFKA KEYCLOAK KIBANA KUBE
    KUBERNETES LDAP MARIADB MEMCACHED MINIO MONGO MONGODB MYSQL NEXUS NOMAD OPENSEARCH POSTGRES POSTGRESQL PROMETHEUS
    RABBITMQ REDIS TEAMCITY TRAEFIK
    ANGULAR DJANGO EXPRESS FASTAPI FLASK GATSBY LARAVEL NEXT NEXTAUTH NUXT RAILS REACT SPRING SVELTE SYMFONY VITE`),
  ...words(`
    AMAZONAWS APPSPOT AZUREWEBSITES BEECEPTOR BLOGSPOT BUBBLEAPPS BUILDSHIP CLOUDAPP CLOUDFRONT CODESANDBOX DUCKDNS
    FIREBASEAPP FORMSPREE GETFORM GITPOD GLITCH GRADIO HEROKUAPP HOOKBIN HOOKDECK HTTPBIN IFTTT INTEGROMAT LOCALHOST
    LOCALTUNNEL LOVABLE MAKE MOCKABLE MOCKAPI MOCKY MODAL MYSHOPIFY NOIP ONRENDER PAGES PAGEKITE PASTEBIN PINGGY
    PIPEDREAM PSTMN PYTHONANYWHERE REPL REPLIT REQUESTBIN REQUESTCATCHER RETOOL SERVEO SMEE STACKBLITZ STREAMLIT
    SURGE SVIX TRYCLOUDFLARE TUNNEL TUNNELMOLE TYPEDREAM WEBCONTAINER WEEBLY WINDMILL WIXSITE WORDPRESS ZEABUR ZROK
    ANVIL APPSMITH APPWRITE CARRD CLEVERCLOUD CONVEX CYCLIC FRAMER GHOST GIGALIXIR GITBOOK HASHNODE HEALTHCHECKS JIMDO
    JOTFORM KINSTA MEDIUM MINTLIFY NHOST PANTHEON PLATFORMSH QOVERY README READTHEDOCS SCALINGO SOFTR SQUARESPACE
    NTFY RAPIDAPI CLARIFAI CODA YOUTRACK STRIKINGLY SUBSTACK TALLY TINES TUMBLR WORKATO WPENGINE`),
]);

/** `part` without its trailing digits. */
function withoutDigits(part: string): string {
  let end = part.length;
  while (end > 0 && part.charCodeAt(end - 1) >= 48 && part.charCodeAt(end - 1) <= 57) end--;
  return part.slice(0, end);
}

/** Forms of one product name, for software that many parties run themselves: the long one and those its own documentation uses. */
const PRODUCT_FORMS: ReadonlyMap<string, string> = new Map([
  'PROMETHEUS PROM', 'POSTGRES POSTGRESQL PG', 'ELASTICSEARCH ELASTIC ES', 'KUBERNETES KUBE K8S', 'MONGODB MONGO',
  'MARIADB MYSQL', 'KEYCLOAK KC', 'METABASE MB', 'MATTERMOST MM', 'ZABBIX ZBX', 'HOMEASSISTANT HASS',
].flatMap((line) => {
  const forms = line.split(' ');
  return forms.map(f => [f, forms[0]!] as const);
}));

/** True when two first name parts are forms of one product name. */
export const isSameProduct = (a: string, b: string): boolean => {
  const product = PRODUCT_FORMS.get(a);
  return product !== undefined && product === PRODUCT_FORMS.get(b);
};

/**
 * True for a first name part that can name a service which is not listed.
 * `isSecretWord` tells whether a part is itself a word for a secret.
 */
export const isUnlistedName = (part: string, isSecretWord: (part: string) => boolean): boolean =>
  part.length >= MIN_NAME && !LISTED_FIRST_PARTS.has(part) && !PRODUCT_FORMS.has(part) && !NO_SERVICE_NAME.has(part)
  && !NO_SERVICE_NAME.has(withoutDigits(part)) && !isSecretWord(part);

// ---------------------------------------------------------------------------
// Names without a service part.
// ---------------------------------------------------------------------------

const GENERAL_CREDENTIAL_PARTS: ReadonlySet<string> = new Set(words(`
  TOKEN TOKENS SECRET PASSWORD PASSWD PASS APIKEY KEY PAT CREDENTIAL CREDENTIALS CREDS AUTH BEARER COOKIE
  API ACCESS ADMIN APP BASIC CLIENT LOGIN SERVICE SESSION USER`));
const GENERAL_ADDRESS_PARTS: ReadonlySet<string> = new Set(words(`
  URL URI ENDPOINT HOST ADDR ADDRESS SERVER BASE API APP AUTH BACKEND SERVICE TOKEN`));

/** True when a credential name does not say which service it is for (`API_TOKEN`). */
export const isGeneralCredential = (parts: readonly string[]): boolean =>
  parts.length > 0 && parts.every(p => GENERAL_CREDENTIAL_PARTS.has(p));

/** True when the name of an address variable does not say which service it is for (`API_BASE_URL`). */
export const isGeneralAddress = (parts: readonly string[]): boolean =>
  parts.length > 0 && parts.every(p => GENERAL_ADDRESS_PARTS.has(p));
