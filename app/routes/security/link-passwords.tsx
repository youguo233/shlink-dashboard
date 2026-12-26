import { redirect } from 'react-router';

export function loader() {
  return redirect('/manage-security/risk-control');
}

export default function RedirectLegacyLinkPasswords() {
  return null;
}
