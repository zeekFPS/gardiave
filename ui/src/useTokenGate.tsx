import { useState } from "react";
import { getToken, setToken } from "./api";

/**
 * Champ mot de passe partage par les ecrans qui ecrivent.
 * `sessionStorage` : le token disparait a la fermeture de l'onglet.
 */
export function useTokenGate() {
  const [token, setTokenInput] = useState(getToken());

  const save = (value: string) => {
    setTokenInput(value);
    setToken(value);
  };

  const tokenField = (
    <label className="token-field">
      <span>Mot de passe administrateur</span>
      <input
        type="password"
        value={token}
        placeholder="requis pour modifier"
        onChange={(e) => save(e.target.value)}
        autoComplete="current-password"
      />
    </label>
  );

  return { token, tokenOk: token.length > 0, tokenField };
}
