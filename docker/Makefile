# Local docker loop for the integration suite. Needs a Docker engine on this
# host; CI (.github/workflows/build-test.yaml) runs the same steps.

APP := TA-cloudflare-traffic-analytics
VERSION ?= 0.1.0

.PHONY: build up test down logs cycle

build:  ## ucc-gen build into ../stage, pointed at the mock
	cd .. && ucc-gen build --source package --ta-version $(VERSION)
	cd .. && rm -r -f stage && mkdir -p stage && cp -r output/$(APP) stage/$(APP)
	cd .. && mkdir -p stage/$(APP)/local && echo "http://mock:8080" > stage/$(APP)/local/cloudflare_api_base
	cd .. && chmod -R 777 stage/$(APP)

up:  ## start Splunk and the mock and wait for health
	docker compose up -d --wait --wait-timeout 360

test:  ## run the suite against the running container
	cd .. && SPLUNK_MGMT_URL=https://127.0.0.1:8089 SPLUNK_USER=admin \
		SPLUNK_PASSWORD=Changeme1! SPLUNK_CONTAINER=ta_cloudflare_splunk \
		pytest tests --ignore=tests/unit --ignore=tests/live -v -ra

down:  ## stop and remove the containers and volumes
	docker compose down -v || true

logs:
	docker compose logs --tail 300 splunk || true

cycle: build up test down
