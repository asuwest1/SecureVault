-- Lists users who lose access to a secret when upgrading to strict secret permissions.
--
-- Before: a permission set on a secret only affected the roles it named. Everyone else kept
--         the access their roles had through the folder.
-- After:  once any role is named on a secret, only the named roles can use it.
--
-- Read-only. Run it against the current database BEFORE deploying the new version, e.g.
--   sqlcmd -S localhost -d securevault -E -W -s "," -i report-secret-acl-impact.sql -o impact.csv
--
-- No rows means nobody is affected. To keep someone's access, add one of their roles to
-- the secret (PUT /api/v1/roles/{roleId}/secret-acl) before upgrading.

SET NOCOUNT ON;

WITH folder_path AS (
    SELECT s.id AS secret_id, f.id AS folder_id, f.parent_folder_id
    FROM secrets s
    JOIN folders f ON f.id = s.folder_id
    WHERE EXISTS (SELECT 1 FROM secret_acl sa WHERE sa.secret_id = s.id)
    UNION ALL
    SELECT fp.secret_id, f.id, f.parent_folder_id
    FROM folder_path fp
    JOIN folders f ON f.id = fp.parent_folder_id
),
folder_access AS (
    SELECT fp.secret_id, ur.user_id,
           MAX(fa.permissions & 1) AS can_view,
           MAX(fa.permissions & 4) AS can_change,
           MAX(fa.permissions & 8) AS can_delete
    FROM folder_path fp
    JOIN folder_acl fa ON fa.folder_id = fp.folder_id
    JOIN user_roles ur ON ur.role_id = fa.role_id
    GROUP BY fp.secret_id, ur.user_id
)
SELECT u.username,
       u.email,
       s.name AS secret_name,
       s.id AS secret_id,
       CASE WHEN s.deleted_at IS NULL THEN 'active' ELSE 'in trash' END AS secret_state,
       CASE WHEN x.can_view   > 0 THEN 'yes' ELSE 'no' END AS loses_view,
       CASE WHEN x.can_change > 0 THEN 'yes' ELSE 'no' END AS loses_change,
       CASE WHEN x.can_delete > 0 THEN 'yes' ELSE 'no' END AS loses_delete
FROM folder_access x
JOIN users u ON u.id = x.user_id
JOIN secrets s ON s.id = x.secret_id
WHERE u.is_active = 1
  AND u.is_super_admin = 0
  AND x.can_view + x.can_change + x.can_delete > 0
  AND NOT EXISTS (
      SELECT 1
      FROM secret_acl sa
      JOIN user_roles ur ON ur.role_id = sa.role_id
      WHERE sa.secret_id = x.secret_id AND ur.user_id = x.user_id)
ORDER BY u.username, s.name;
