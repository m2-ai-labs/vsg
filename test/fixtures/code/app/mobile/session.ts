// PLANTED: a token saved in AsyncStorage (vsg-expo-token-in-asyncstorage).
import AsyncStorage from "@react-native-async-storage/async-storage";

export async function saveToken(accessToken: string) {
  await AsyncStorage.setItem("access_token", accessToken);
}
