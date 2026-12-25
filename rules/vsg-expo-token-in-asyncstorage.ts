import AsyncStorage from "@react-native-async-storage/async-storage";
import * as SecureStore from "expo-secure-store";

export async function saveLogin(accessToken: string, refreshToken: string, user: object) {
  // ruleid: vsg-expo-token-in-asyncstorage
  await AsyncStorage.setItem("access_token", accessToken);
  // ruleid: vsg-expo-token-in-asyncstorage
  await AsyncStorage.setItem("supabase.auth.token", JSON.stringify({ accessToken, refreshToken }));
  // ruleid: vsg-expo-token-in-asyncstorage
  await AsyncStorage.setItem("userSession", JSON.stringify(user));
  // ruleid: vsg-expo-token-in-asyncstorage
  await AsyncStorage.setItem(`auth-${user}`, accessToken);

  // ok: vsg-expo-token-in-asyncstorage
  await SecureStore.setItemAsync("access_token", accessToken);
  // ok: vsg-expo-token-in-asyncstorage
  await AsyncStorage.setItem("theme", "dark");
  // ok: vsg-expo-token-in-asyncstorage
  await AsyncStorage.setItem("onboarding_done", "true");
  // The word "author" contains "auth" but is not an auth value.
  // ok: vsg-expo-token-in-asyncstorage
  await AsyncStorage.setItem("last_author", "jane");
}
