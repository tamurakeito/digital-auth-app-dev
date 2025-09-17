import { executeSignTransactions } from "./executeSignTransactions";
import { executeTokenEndpoint } from "./executeTokenEndopoint";
import { executeAuthRequest } from "./executeAuthRequest";

(async () => {
  // 1. トークンエンドポイントを実行してアクセストークンを取得
  const tokenResponse = await executeTokenEndpoint();
  if (!tokenResponse) {
    console.error('Failed to obtain access token.');
    return;
  }

  // 2. 取得したアクセストークンを使って署名トランザクションエンドポイントを実行
  const signResponse = await executeSignTransactions(tokenResponse.accessToken);
  if (!signResponse) {
    console.error('Failed to execute sign transactions.');
    return;
  }

  // 3. 取得した sign_transaction_id を使って認可リクエストを実行
  await executeAuthRequest(signResponse.sign_transaction_id);
})();