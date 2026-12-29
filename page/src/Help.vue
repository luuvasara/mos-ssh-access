<!-- An info button with its explanation. A mouse or pen over the button opens it,
     and so does keyboard focus; on a touch screen a tap opens it and it stays
     until something else is touched. Each pointer event says what caused it, so
     a mouse on a touch screen hovers too. The pointer can move onto the
     explanation and rest there; moving away leaves it open while the button has
     the keyboard focus.
     A tap outside closes it also where a tapped button gets no focus (WebKit), so
     no blur follows. Tab closes it first: closed by losing focus, Vuetify would
     take focus back. -->
<template>
  <v-btn ref="button" icon variant="text" size="x-small" :aria-label="text" @click="open = true" @focus="byKeyboard" @blur="open = false"
    @keydown.tab="open = false" @keydown.esc="open = false" @pointerenter="over" @pointerleave="away">
    <v-icon icon="mdi-information-outline" size="18" />
    <v-tooltip v-model="open" eager activator="parent" :open-on-hover="false" :open-on-focus="false" :open-on-click="false"
      :text="text" :aria-label="text" location="top" max-width="300" content-class="help-tip"
      :content-props="{ style: 'pointer-events: auto', onPointerenter: over, onPointerleave: away }" />
  </v-btn>
</template>

<script setup>
import { onBeforeUnmount, ref, watch } from 'vue';

defineProps({ text: { type: String, required: true } });
const open = ref(false);
const button = ref(null);
const byKeyboard = (event) => { if (event.target.matches(':focus-visible')) open.value = true; };
let closing;
const over = (event) => {
  if (event.pointerType === 'touch') return;
  clearTimeout(closing);
  open.value = true;
};
// a moment's wait, so that the pointer can cross the gap to the explanation
const away = (event) => {
  if (event.pointerType === 'touch') return;
  clearTimeout(closing);
  closing = setTimeout(() => { if (!button.value?.$el.matches(':focus-visible')) open.value = false; }, 200);
};
const outside = (event) => { if (!button.value.$el.contains(event.target) && !event.target.closest?.('.help-tip')) open.value = false; };
const listen = (on) => document[on ? 'addEventListener' : 'removeEventListener']('pointerdown', outside, true);
watch(open, listen);
onBeforeUnmount(() => {
  clearTimeout(closing);
  listen(false);
});
</script>
