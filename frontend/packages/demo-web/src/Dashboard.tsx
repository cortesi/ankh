import { isVerified } from "@ankh/auth-react";
import {
  canManageOrg,
  DeviceSessionsPanel,
  EmailSettings,
  NewOrgForm,
  OrgMembersPanel,
  useAuth,
  useCurrentOrg,
  VerificationBanner,
} from "@ankh/auth-react";
import { Button, Card, CardContent, CardDescription, CardHeader, CardTitle } from "@ankh/ui";

import { useNotify } from "./Layout";

/** Authenticated landing page exercising the org, members, and device surfaces. */
export function Dashboard() {
  const notify = useNotify();
  const { user } = useAuth();
  const { currentOrg, orgs, setCurrentOrgId } = useCurrentOrg();

  return (
    <div className="demo-dashboard">
      {user && !isVerified(user) ? <VerificationBanner notify={notify} /> : null}

      <Card>
        <CardHeader>
          <CardTitle>Account</CardTitle>
          <CardDescription>The identity returned by /api/v1/auth/me.</CardDescription>
        </CardHeader>
        <CardContent>
          <dl className="demo-detail">
            <dt>Username</dt>
            <dd>{user?.username}</dd>
            <dt>Email</dt>
            <dd>{user?.email}</dd>
            <dt>Verified</dt>
            <dd>{isVerified(user) ? "yes" : "no"}</dd>
          </dl>
        </CardContent>
      </Card>

      <EmailSettings
        topics={{
          "app-updates": { label: "App updates", description: "Send me Ankh demo updates." },
          "demo-news": { label: "Demo news", description: "Send me news about the demo." },
        }}
      />

      <Card>
        <CardHeader>
          <CardTitle>Organizations</CardTitle>
          <CardDescription>Switch the active organization.</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="demo-org-switcher">
            {orgs.map((org) => (
              <Button
                key={org.id}
                onClick={() => setCurrentOrgId(org.id)}
                size="sm"
                variant={org.id === currentOrg?.id ? "primary" : "ghost"}
              >
                {org.display_name ?? org.name}
              </Button>
            ))}
          </div>
        </CardContent>
      </Card>

      <NewOrgForm
        notify={notify}
        onCreated={(org) => notify(`Switched to ${org.display_name ?? org.name}.`)}
      />

      {currentOrg ? (
        currentOrg.is_personal ? (
          <Card>
            <CardHeader>
              <CardTitle>Members</CardTitle>
              <CardDescription>
                Personal workspaces do not have team members or invites. Create or switch to a
                shared organization to manage membership.
              </CardDescription>
            </CardHeader>
          </Card>
        ) : (
          <section>
            <h2>Members of {currentOrg.display_name ?? currentOrg.name}</h2>
            <OrgMembersPanel
              canManage={canManageOrg(currentOrg)}
              notify={notify}
              orgId={currentOrg.id}
            />
          </section>
        )
      ) : null}

      <section>
        <h2>Devices</h2>
        <DeviceSessionsPanel notify={notify} />
      </section>
    </div>
  );
}
