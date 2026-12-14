package gates.registry_api_controls

import rego.v1

default allow := false

allow if count(violations) == 0

violations contains "The profile must identify this service as nasa-pds-registry-api." if {
	object.get(input, "service", "") != "nasa-pds-registry-api"
}

violations contains "The API mode must be metadata_search_only." if {
	object.get(input, "api_mode", "") != "metadata_search_only"
}

violations contains "Data classification must be explicitly public, cui, or export_controlled." if {
	not object.get(input, "data_classification", "") in {"public", "cui", "export_controlled"}
}

violations contains "sensor_observations must be explicitly true or false." if {
	not is_boolean(object.get(input, "sensor_observations", null))
}

violations contains "geospatial_observations must be explicitly true or false." if {
	not is_boolean(object.get(input, "geospatial_observations", null))
}

violations contains "ot_actuation must be explicitly true or false." if {
	not is_boolean(object.get(input, "ot_actuation", null))
}

violations contains "This metadata API must not issue OT actuation commands." if {
	object.get(input, "ot_actuation", false) == true
}

violations contains "The public API ingress must use TLS." if {
	object.get(object.get(input, "deployment", {}), "tls_ingress", false) != true
}

violations contains "The workload must use private tasks without directly assigned public IPs." if {
	deployment := object.get(input, "deployment", {})
	object.get(deployment, "private_tasks", false) != true
}

violations contains "The workload must use private tasks without directly assigned public IPs." if {
	deployment := object.get(input, "deployment", {})
	object.get(deployment, "direct_public_task_ip", true) != false
}

violations contains "CUI requires an approved boundary, owner approval, and record-level authorization." if {
	object.get(input, "data_classification", "") == "cui"
	authorization := object.get(input, "authorization", {})
	object.get(authorization, "cui_boundary_approved", false) != true
}

violations contains "CUI requires an approved boundary, owner approval, and record-level authorization." if {
	object.get(input, "data_classification", "") == "cui"
	authorization := object.get(input, "authorization", {})
	object.get(authorization, "cui_owner_approved", false) != true
}

violations contains "CUI requires an approved boundary, owner approval, and record-level authorization." if {
	object.get(input, "data_classification", "") == "cui"
	authorization := object.get(input, "authorization", {})
	object.get(authorization, "record_level_authorization", false) != true
}

violations contains "Export-controlled data requires a classification and authorization reference." if {
	object.get(input, "data_classification", "") == "export_controlled"
	export := object.get(input, "export_control", {})
	object.get(export, "classification", "") == ""
}

violations contains "Export-controlled data requires a classification and authorization reference." if {
	object.get(input, "data_classification", "") == "export_controlled"
	export := object.get(input, "export_control", {})
	object.get(export, "authorization_reference", "") == ""
}

sensor_required_fields := {
	"source_id",
	"instrument_id",
	"collected_at",
	"measurement_method",
	"units",
	"calibration_record_id",
	"raw_sha256",
	"processing_version",
}

missing_sensor_fields contains field if {
	object.get(input, "sensor_observations", false) == true
	sensor := object.get(input, "sensor", {})
	some field in sensor_required_fields
	object.get(sensor, field, "") == ""
}

violations contains "Sensor raw_sha256 must be a 64-character hexadecimal SHA-256 digest." if {
	object.get(input, "sensor_observations", false) == true
	sensor := object.get(input, "sensor", {})
	not regex.match("^[a-fA-F0-9]{64}$", object.get(sensor, "raw_sha256", ""))
}

violations contains sprintf("Sensor provenance is missing required fields: %v.", [sort(missing_sensor_fields)]) if {
	count(missing_sensor_fields) > 0
}

violations contains "Geospatial observations require sensor observations." if {
	object.get(input, "geospatial_observations", false) == true
	object.get(input, "sensor_observations", false) != true
}

geospatial_required_fields := {
	"coordinate_reference_system",
	"horizontal_datum",
	"vertical_datum",
	"coordinate_units",
}

missing_geospatial_fields contains field if {
	object.get(input, "sensor_observations", false) == true
	object.get(input, "geospatial_observations", false) == true
	geospatial := object.get(input, "geospatial", {})
	some field in geospatial_required_fields
	object.get(geospatial, field, "") == ""
}

violations contains sprintf("Geospatial provenance is missing required fields: %v.", [sort(missing_geospatial_fields)]) if {
	count(missing_geospatial_fields) > 0
}

violations contains "Geospatial datum values must not be unspecified." if {
	object.get(input, "geospatial_observations", false) == true
	geospatial := object.get(input, "geospatial", {})
	some field in {"horizontal_datum", "vertical_datum"}
	lower(object.get(geospatial, field, "")) == "unspecified"
}
