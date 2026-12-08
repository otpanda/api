-- Every native Android session gets its device_session_info row the moment it is created, as "unknown" (no browser, OS or name).
-- The sign-in that created it may fill the row in the same batch; after that the browser and OS can never change, only the display name.
-- A trigger, not a code path, so a sign-in route added later cannot forget the row.
CREATE TRIGGER device_sessions_platform_unknown AFTER INSERT ON device_sessions WHEN NEW.client_kind='android'
BEGIN
 INSERT OR IGNORE INTO device_session_info(device_id,owner_id,browser,os,name) VALUES (NEW.device_id,NEW.owner_id,NULL,NULL,NULL);
END;
