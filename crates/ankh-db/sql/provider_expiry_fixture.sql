INSERT INTO provider_flows(provider,intent,state_hash,binding_hash,client_id,callback,destination,user_id,expires_at)
SELECT 'google','link',s,'binding','client','callback','/',id,now() FROM users CROSS JOIN unnest(ARRAY['state',NULL]) s;
INSERT INTO provider_invitations(token_hash,provider,user_id,subject_hash,expires_at)
SELECT 'invitation','google',id,'subject',now() FROM users;
INSERT INTO recovery_codes SELECT id,'durable' FROM users;
INSERT INTO recovery_tickets(user_id,digest,code_digest,revision,pending,expires_at)
SELECT id,'ticket','durable',1,ARRAY['new'],now() FROM users;
INSERT INTO recovery_attempts SELECT id,1,now() FROM users;
INSERT INTO pending_recovery_codes(user_id,session_id,digest,revision,pending,expires_at)
SELECT user_id,id,'digest',1,ARRAY['new'],now() FROM sessions;
