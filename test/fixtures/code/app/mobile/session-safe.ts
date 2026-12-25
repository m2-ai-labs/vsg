// SAFE: the token goes to the secure store; AsyncStorage only holds a preference.
import AsyncStorage from "@react-native-async-storage/async-storage";
import * as SecureStore from "expo-secure-store";

export async function saveToken(accessToken: string) {
  await SecureStore.setItemAsync("access_token", accessToken);
  await AsyncStorage.setItem("theme", "dark");
}
