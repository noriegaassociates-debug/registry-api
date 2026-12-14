package gates.registry_api_controls_test

import data.gates.registry_api_controls as controls
import rego.v1

golden_profile := {
	"service": "nasa-pds-registry-api",
	"api_mode": "metadata_search_only",
	"data_classification": "public",
	"sensor_observations": false,
	"geospatial_observations": false,
	"ot_actuation": false,
	"deployment": {
		"platform": "ecs_fargate",
		"tls_ingress": true,
		"private_tasks": true,
		"direct_public_task_ip": false,
	},
}

test_golden_profile_allowed if {
	controls.allow with input as golden_profile
	count(controls.violations) == 0 with input as golden_profile
}

test_cui_rejected_without_boundary_and_record_authorization if {
	cui_profile := object.union(golden_profile, {"data_classification": "cui"})
	not controls.allow with input as cui_profile
	"CUI requires an approved boundary, owner approval, and record-level authorization." in controls.violations with input as cui_profile
}

test_cui_allowed_only_with_explicit_approvals if {
	cui_profile := object.union(golden_profile, {
		"data_classification": "cui",
		"authorization": {
			"cui_boundary_approved": true,
			"cui_owner_approved": true,
			"record_level_authorization": true,
		},
	})
	controls.allow with input as cui_profile
}

test_export_controlled_data_requires_authorization_reference if {
	export_profile := object.union(golden_profile, {
		"data_classification": "export_controlled",
		"export_control": {"classification": "review_required"},
	})
	not controls.allow with input as export_profile
	"Export-controlled data requires a classification and authorization reference." in controls.violations with input as export_profile
}

test_ot_actuation_is_rejected if {
	actuation_profile := object.union(golden_profile, {"ot_actuation": true})
	not controls.allow with input as actuation_profile
	"This metadata API must not issue OT actuation commands." in controls.violations with input as actuation_profile
}

test_sensor_observations_require_provenance if {
	sensor_profile := object.union(golden_profile, {
		"sensor_observations": true,
		"sensor": {
			"source_id": "sensor-source-01",
			"instrument_id": "instrument-01",
			"collected_at": "2026-01-01T00:00:00Z",
			"measurement_method": "validated-method-v1",
			"units": "mg/L",
			"calibration_record_id": "cal-2026-01",
			"raw_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"processing_version": "1.0.0",
		},
	})
	controls.allow with input as sensor_profile
}

test_geospatial_observations_require_coordinate_provenance if {
	geospatial_profile := object.union(golden_profile, {
		"sensor_observations": true,
		"geospatial_observations": true,
		"sensor": {
			"source_id": "sensor-source-01",
			"instrument_id": "instrument-01",
			"collected_at": "2026-01-01T00:00:00Z",
			"measurement_method": "validated-method-v1",
			"units": "mg/L",
			"calibration_record_id": "cal-2026-01",
			"raw_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"processing_version": "1.0.0",
		},
		"geospatial": {
			"coordinate_reference_system": "EPSG:4326",
			"horizontal_datum": "WGS 84",
			"vertical_datum": "EGM2008",
			"coordinate_units": "degrees",
		},
	})
	controls.allow with input as geospatial_profile
}

test_invalid_sensor_digest_is_rejected if {
	sensor_profile := object.union(golden_profile, {
		"sensor_observations": true,
		"sensor": {
			"source_id": "sensor-source-01",
			"instrument_id": "instrument-01",
			"collected_at": "2026-01-01T00:00:00Z",
			"measurement_method": "validated-method-v1",
			"units": "mg/L",
			"calibration_record_id": "cal-2026-01",
			"raw_sha256": "not-a-sha256",
			"processing_version": "1.0.0",
		},
	})
	not controls.allow with input as sensor_profile
	"Sensor raw_sha256 must be a 64-character hexadecimal SHA-256 digest." in controls.violations with input as sensor_profile
}

test_missing_geospatial_provenance_is_rejected if {
	geospatial_profile := object.union(golden_profile, {
		"sensor_observations": true,
		"geospatial_observations": true,
		"sensor": {
			"source_id": "sensor-source-01",
			"instrument_id": "instrument-01",
			"collected_at": "2026-01-01T00:00:00Z",
			"measurement_method": "validated-method-v1",
			"units": "mg/L",
			"calibration_record_id": "cal-2026-01",
			"raw_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"processing_version": "1.0.0",
		},
		"geospatial": {
			"coordinate_reference_system": "EPSG:4326",
			"horizontal_datum": "WGS 84",
			"vertical_datum": "unspecified",
			"coordinate_units": "degrees",
		},
	})
	not controls.allow with input as geospatial_profile
	"Geospatial datum values must not be unspecified." in controls.violations with input as geospatial_profile
}

test_missing_tls_is_rejected if {
	insecure_profile := object.union(golden_profile, {"deployment": {
		"platform": "ecs_fargate",
		"tls_ingress": false,
		"private_tasks": true,
		"direct_public_task_ip": false,
	}})
	not controls.allow with input as insecure_profile
	"The public API ingress must use TLS." in controls.violations with input as insecure_profile
}
