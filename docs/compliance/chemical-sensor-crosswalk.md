# Chemical-sensor provenance and compliance crosswalk

## Purpose and boundary

This is a planning crosswalk for evaluating this repository against a proposed
chemical-sensor provenance use case. It is not a compliance determination,
authorization to operate, or safety case.

The repository is NASA PDS Registry API: a Spring Boot search API over
OpenSearch for PDS products and metadata. Its current deployment examples use
AWS ECS/Fargate, not Kubernetes. It is not a sensor acquisition system,
industrial control system, nuclear safety system, or CUI boundary. Any
production use with chemical, nuclear, export-controlled, or CUI data requires
separate system-boundary, classification, privacy, safety, and regulatory
reviews.

## What exists in this repository

| Area | Evidence in this repository | Assessment for the proposed use |
|---|---|---|
| Product identity and lineage | Product identifiers, hierarchy/search endpoints, version selection, and PDS label transformers in `service/` and `model/` | Reusable as a metadata discovery layer. It does not by itself prove sensor custody, measurement integrity, calibration, or chain of custody. |
| Data handling | OpenAPI search API and OpenSearch integration | The API searches registered metadata and products. Do not assume it is suitable for storing raw CUI, controlled technical data, or safety-significant records. |
| Access restriction | Requirement #466 in `docs/requirements/`; `SecurityValidationFilter` checks query parameters and forwarded hosts | The filter is not authorization or per-record classification enforcement. Verify the #466 requirement's implementation and test it before exposing restricted records. |
| Hosting and network | `terraform/ecs.tf`, `terraform/README.md` | ECS/Fargate, public-facing load balancer, private task network, CloudWatch logs, and OpenSearch dependencies are described. This is not a Kubernetes or O-RAN deployment baseline. |
| Monitoring | `service/pom.xml` includes Spring Boot Actuator; ECS logs and `/health` are present | A metrics dependency is not proof of Prometheus scraping, alert coverage, audit retention, or security-event monitoring. |
| Secure development | `.github/workflows/codeql-analysis.yml` and `.github/workflows/secrets-detection.yaml` | CodeQL and secret scanning are present. No OVAL production pipeline or complete compliance evidence package was found in the repository. |
| Automation and assessment | No Kubernetes manifests, Ansible playbooks, OVAL definitions, or O-RAN configuration found | These are proposed integrations, not current capabilities. |

An initial OPA policy and test suite are in `policies/gates/`. They define an
explicit public-metadata-search profile and regression cases for CUI,
export-controlled data, OT actuation, TLS ingress, and sensor/geospatial
provenance. The GitHub Actions workflow runs these unit tests. The test
fixtures validate policy logic; they are not extracted evidence, a deployment
admission controller, or proof that this service enforces the represented
conditions.

## Crosswalk and intended roles

Use the applicable control catalog and regulatory overlays only after the
system boundary and information category are approved. “Mapped” below means a
candidate relationship, not demonstrated compliance.

| Framework / capability | Candidate use | Current state and evidence needed |
|---|---|---|
| NIST SP 800-53 Rev. 5 | Primary federal information-system control catalog; select and tailor controls from the approved impact categorization and overlays | Candidate baseline only. Build a control implementation statement linked to evidence, responsible owner, test method, and status. Do not claim every control applies. |
| NIST SP 800-82 Rev. 3 | OT-specific guidance for sensors, gateways, control networks, and safe monitoring boundaries | Applicable to the sensor/OT portion if it is in scope. Keep monitoring and analytics read-only unless a separately approved safety and change-control process allows otherwise. |
| NIST SP 800-171 Rev. 3 | CUI protection requirements when a nonfederal system or contractor environment handles CUI | Use only where contract/agency requirements make it applicable. Define CUI categories, authorized users, boundary, flows, marking, storage, and evidence with the CUI owner. |
| CUI program / categorization | Determine whether information is CUI and which category, dissemination controls, and handling rules apply | The API has no demonstrated CUI labeling or record-level enforcement. Use the agency CUI authority and applicable CUI Registry category; do not infer CUI from “nuclear,” “geospatial,” or sensor data alone. |
| NRC requirements | Assess applicable NRC requirements for the actual licensee, facility, system, and safety/security function | NRC applicability is not established by this repository. A nuclear licensee's compliance and cyber-security staff must identify the applicable regulations, license conditions, regulatory guides, and approved program. |
| DOE requirements | Consider only if the facility, contract, or authorizing organization is DOE-regulated | Identify the DOE directives, contract clauses, quality assurance, and cybersecurity requirements with the responsible DOE authority. Do not substitute NRC requirements for DOE requirements or vice versa. |
| Defense Production Act (DPA) Title III / Title 50 | Separate statutory and programmatic review where a DPA Title III award or activity applies | “Title 50” is ambiguous between Title 50 of the U.S. Code and Title 50 of the CFR. DPA Title III is not itself a nuclear control baseline. Record the exact statute, award terms, and agency interpretation before mapping obligations. |
| Export Administration Regulations (EAR) | Export classification and authorization review for controlled technology/software/data and transfers | Review the applicable EAR provisions, including 15 CFR Part 734, with the empowered export-control official. The API does not classify exports or enforce export restrictions. Do not treat this crosswalk as an export determination. |
| MITRE ATT&CK | Threat-informed detection and response scenarios for IT and, where appropriate, ICS/OT | Use as a threat behavior knowledge base, not as a compliance control catalog. Link each selected technique to telemetry, detection, response owner, and test evidence. |
| OVAL | Machine-readable host/configuration/vulnerability checks for supported platforms | Add only after selecting the OVAL content, scanner, platform versions, update cadence, and evidence-retention process. Validate definitions and scanner results; an OVAL result is not proof of regulatory compliance. |
| O-RAN | Only if O-RAN radio access network components are within the actual system boundary | No O-RAN components are present here. If in scope, map applicable O-RAN security specifications and operator requirements to the RAN components and interfaces; do not conflate this with sensor or registry controls. |
| Kubernetes | Optional future hosting/orchestration platform | Not present. If adopted, establish cluster hardening, identity/RBAC, admission controls, image provenance, network policy, secrets, audit logging, backup, and workload security as a separate deployment baseline. |
| Prometheus | Metrics collection and alerting for approved service/host signals | Actuator is present, but Prometheus integration is not evidenced. Define authenticated scrape boundaries, metrics allowlist, retention, alert ownership, and avoid exposing sensitive labels or data. |
| Ansible | Repeatable configuration management and evidence-producing hardening | No playbooks are present. Use reviewed, versioned playbooks with approvals, idempotency checks, secrets management, and change/audit records; keep changes out of safety systems unless authorized. |
| PHENIX / Sandia test environment | Candidate isolated test harness for sensor, spectral, LiDAR, provenance, and detection validation | The specific PHENIX and “Sandia mini mega” systems are not identified in this repository. Treat them as unconfirmed external test environments; verify ownership, authorization, purpose, interfaces, and data handling before connecting them. |

## Sensor provenance and geospatial evidence

For chemical-sensor, spectral, and LiDAR records, model provenance as immutable
observations and derived products rather than as an unverified narrative field.
At minimum, define and validate:

- sensor and instrument identity, serial/asset identifier, firmware, operator,
  collection time source, and calibration/maintenance record identifiers;
- analyte or measurand, units, method, detection limits, uncertainty, quality
  flags, and the controlled vocabulary/schema version;
- raw-object cryptographic digest, acquisition record, ingestion actor/time,
  transformation chain, algorithm/software version, and signatures or trusted
  attestations where required;
- spectral acquisition parameters and reference-library identity/version,
  with source attribution, rights, and method for any USGS-derived reference
  data; “USGS fingerprint” must be defined as a specific dataset or method;
- LiDAR and derived geospatial CRS, coordinate epoch where relevant, horizontal
  and vertical datum, geoid/ellipsoid model, units, sensor pose, and processing
  lineage; preserve original coordinates and transformation parameters;
- NASA instrument/source identifiers and the applicable instrument metadata
  and archive conventions, rather than assuming PDS metadata automatically
  meets a chemical-sector or nuclear record requirement.

The registry can be evaluated as an index/discovery layer for approved
metadata. Keep raw measurements and restricted records in purpose-built,
authorized stores unless a data-owner assessment approves this service for
them. Enforce classification and authorization before indexing and again at
query time; metadata can itself be controlled information.

## Bootstrap sequence

1. **Set the authority and boundary.** Identify system owner, mission/use case,
   facility/licensee, users, data owners, safety authority, authorizing official,
   export-control official, and all external test environments. Draw system,
   OT, cloud, data, and trust boundaries; identify read-only versus control
   paths.
2. **Classify information and select baselines.** Have the responsible agency
   or contract authority determine CUI categories and handling rules. Determine
   federal impact level, select/tailor the NIST 800-53 baseline, apply 800-82
   guidance to OT, and apply 800-171 only where its scope is applicable.
   Obtain separate written applicability decisions for NRC, DOE, DPA Title III,
   and EAR.
3. **Specify provenance before integration.** Define sensor and spectral/LiDAR
   schemas, source authority, identity, calibration, geodesy, hashing,
   signatures, retention, access labels, and correction/versioning behavior.
   Test the schema with synthetic or approved non-sensitive data.
4. **Build the evidence crosswalk.** For each applicable control or regulatory
   requirement, record identifier/version, applicability rationale,
   implementation owner, repository/system evidence, test procedure, result,
   gap, and remediation date. Map ATT&CK detections and OVAL checks as
   supporting evidence, not replacements for controls.
5. **Harden and assess the deployment.** First assess the existing ECS design
   and its public load balancer, task roles, OpenSearch access, logging, and
   record-level authorization. Add Prometheus/Ansible or Kubernetes only as
   approved changes with independent configuration and security tests. Keep
   O-RAN out of scope unless its equipment is actually part of the boundary.
6. **Validate in an isolated testbed.** Verify provenance tamper detection,
   classification enforcement, query authorization, export-control handling,
   data minimization, backup/restore, monitoring, and safe failure behavior.
   Use PHENIX/Sandia only after the testbed identities and authorization are
   confirmed. No test should connect to production OT or issue control commands
   without explicit operational approval.
7. **Authorize and continuously monitor.** Close findings, retain signed
   assessment and approval evidence, monitor configuration/vulnerability
   changes, refresh applicable OVAL content, and reassess after system,
   instrument, data-category, or regulatory changes.

## Decisions required before claiming coverage

- Which agency owns the CUI determination and which CUI Registry categories
  and dissemination controls apply?
- Which NRC licensee/facility and NRC requirements, or which DOE organization
  and directives, are in scope?
- Does “Title 50” mean 50 U.S.C. (and which DPA Title III award/activity) or
  Title 50 CFR? Which export classifications and EAR authorizations apply?
- What exact USGS spectral reference datasets or “fingerprints” are required,
  and what are the names and approved interfaces for the PHENIX and Sandia
  environments?
- Is the target architecture this repository's current ECS service, or a
  separately authorized Kubernetes/OT edge deployment? Is O-RAN actually in
  the boundary?
- Which NASA instruments and instrument metadata standards are relevant to the
  sensor observations?

Until these decisions are recorded by the responsible authorities, this
crosswalk is a gap-discovery aid only and must not be used to represent the
repository or a deployment as compliant, NRC/DOE-approved, CUI-authorized, or
export-cleared.
