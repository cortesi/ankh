GRANT SELECT, UPDATE(id) ON ankh_quiescence TO @runtime;
GRANT SELECT, INSERT(writer), UPDATE(acknowledged), DELETE ON ankh_writers TO @runtime;
